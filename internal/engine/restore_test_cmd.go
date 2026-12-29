package engine

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/phantomwar/ad-postgres-backup/internal/config"
	"github.com/phantomwar/ad-postgres-backup/internal/crypto"
	"github.com/phantomwar/ad-postgres-backup/internal/rotation"
)

// RunRestoreTest locates the latest database backup in BACKUP_DIR, validates its checksum,
// decrypts it if age-encrypted, starts an ephemeral PostgreSQL instance, restores the backup,
// and executes RESTORE_TEST_QUERY to verify recoverability.
func RunRestoreTest(ctx context.Context, logger *slog.Logger, cfg *config.Config, runner CommandRunner) (string, error) {
	backupFile, err := rotation.FindLatestDatabaseBackup(cfg.BackupDir, cfg.StoragePrefix)
	if err != nil {
		return "", err
	}
	logger.Info("selected backup for restore-test", "file", backupFile)

	if err := crypto.VerifySHA256File(backupFile); err != nil {
		return "", fmt.Errorf("checksum verification failed: %w", err)
	}

	tmpWork, err := os.MkdirTemp("", "ad-pg-restore-test-*")
	if err != nil {
		return "", err
	}
	defer cleanupRestoreTestWork(runner, tmpWork)

	plainPath := backupFile
	if strings.HasSuffix(backupFile, ".age") {
		plainName := strings.TrimSuffix(filepath.Base(backupFile), ".age")
		plainPath = filepath.Join(tmpWork, plainName)
		logger.Info("decrypting age backup for restore verification")
		if err := crypto.DecryptFile(backupFile, plainPath, crypto.DecryptionConfig{
			Identity:   cfg.AgeIdentity,
			Passphrase: cfg.BackupPass,
		}); err != nil {
			return "", fmt.Errorf("decrypt backup: %w", err)
		}
	}

	pgData, logFile, useSuExec, err := prepareRestoreTestDirs(tmpWork)
	if err != nil {
		return "", err
	}

	// Only server daemons (initdb, pg_ctl) forbid running as root; client utilities
	// (createdb, pg_restore, psql) connect over 127.0.0.1 (--auth=trust) as the caller UID
	// so they retain read access to decrypted files and bind-mounted :ro backups.
	runServerPG := func(bin string, args ...string) error {
		if useSuExec {
			wrapped := append([]string{"postgres", bin}, args...)
			return runner.Run(ctx, "su-exec", wrapped, nil, nil, nil)
		}
		return runner.Run(ctx, bin, args, nil, nil, nil)
	}

	portStr := strconv.Itoa(cfg.RestoreTestPort)
	logger.Info("initializing ephemeral PostgreSQL cluster", "port", portStr)
	if err := runServerPG("initdb", "-D", pgData, "-E", "UTF8", "--auth=trust", "-U", "postgres"); err != nil {
		return "", fmt.Errorf("initdb: %w", err)
	}
	pgOpts := fmt.Sprintf("-p %s -k %s -c listen_addresses=127.0.0.1", portStr, tmpWork)
	if err := runServerPG("pg_ctl", "-D", pgData, "-l", logFile, "-o", pgOpts, "-w", "start"); err != nil {
		if logBytes, rErr := os.ReadFile(logFile); rErr == nil && len(logBytes) > 0 {
			return "", fmt.Errorf("pg_ctl start: %w\n--- postgres.log ---\n%s", err, strings.TrimSpace(string(logBytes)))
		}
		return "", fmt.Errorf("pg_ctl start: %w", err)
	}
	defer func() {
		_ = runServerPG("pg_ctl", "-D", pgData, "-m", "immediate", "stop")
	}()

	const targetDB = "restore_verify"
	if err := runner.Run(ctx, "createdb", []string{"-h", "127.0.0.1", "-p", portStr, "-U", "postgres", targetDB}, nil, nil, nil); err != nil {
		return "", fmt.Errorf("createdb: %w", err)
	}

	lower := strings.ToLower(plainPath)
	switch {
	case strings.HasSuffix(lower, ".dump") || isDir(plainPath):
		if err := runner.Run(ctx, "pg_restore", []string{"-h", "127.0.0.1", "-p", portStr, "-U", "postgres", "-d", targetDB, "--no-owner", "--no-privileges", plainPath}, nil, nil, nil); err != nil {
			return "", fmt.Errorf("pg_restore: %w", err)
		}
	case strings.HasSuffix(lower, ".sql.gz") || strings.HasSuffix(lower, ".gz"):
		f, err := os.Open(plainPath)
		if err != nil {
			return "", err
		}
		gz, err := gzip.NewReader(f)
		if err != nil {
			_ = f.Close()
			return "", fmt.Errorf("open gzip stream: %w", err)
		}
		// Stream decompressed SQL directly to psql over TCP localhost.
		err = runner.Run(ctx, "psql", []string{"-h", "127.0.0.1", "-p", portStr, "-U", "postgres", "-d", targetDB, "-v", "ON_ERROR_STOP=1"}, nil, gz, nil)
		_ = gz.Close()
		_ = f.Close()
		if err != nil {
			return "", fmt.Errorf("psql gzip restore: %w", err)
		}
	default:
		f, err := os.Open(plainPath)
		if err != nil {
			return "", err
		}
		err = runner.Run(ctx, "psql", []string{"-h", "127.0.0.1", "-p", portStr, "-U", "postgres", "-d", targetDB, "-v", "ON_ERROR_STOP=1"}, nil, f, nil)
		_ = f.Close()
		if err != nil {
			return "", fmt.Errorf("psql restore: %w", err)
		}
	}

	var out bytes.Buffer
	if err := runner.Run(ctx, "psql", []string{"-h", "127.0.0.1", "-p", portStr, "-U", "postgres", "-d", targetDB, "-tAc", cfg.RestoreTestQuery}, nil, nil, &out); err != nil {
		return "", fmt.Errorf("sanity query failed: %w", err)
	}

	res := strings.TrimSpace(out.String())
	logger.Info("restore-test passed", "backup", backupFile, "query_result", res)
	return res, nil
}

func isDir(p string) bool {
	info, err := os.Stat(p)
	return err == nil && info.IsDir()
}

// cleanupRestoreTestWork removes the temporary restore workspace. When the
// workspace was chowned to postgres, root without CAP_DAC_OVERRIDE cannot
// traverse pgdata (0700) or unlink files inside a postgres-owned directory, so
// delegate removal to the postgres user before falling back to RemoveAll.
func cleanupRestoreTestWork(runner CommandRunner, tmpWork string) {
	if os.Geteuid() == 0 {
		if err := runner.Run(context.Background(), "su-exec", []string{"postgres", "rm", "-rf", tmpWork}, nil, nil, nil); err == nil {
			return
		}
	}
	_ = os.RemoveAll(tmpWork)
}

func prepareRestoreTestDirs(tmpWork string) (pgData, logFile string, useSuExec bool, err error) {
	pgData = filepath.Join(tmpWork, "pgdata")
	if err := os.MkdirAll(pgData, 0o700); err != nil {
		return "", "", false, err
	}
	logFile = filepath.Join(tmpWork, "postgres.log")
	if err := os.WriteFile(logFile, nil, 0o600); err != nil {
		return "", "", false, err
	}
	if os.Geteuid() != 0 {
		return pgData, logFile, false, nil
	}
	u, err := user.Lookup("postgres")
	if err != nil {
		return "", "", false, fmt.Errorf("lookup postgres user: %w", err)
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return "", "", false, fmt.Errorf("parse postgres uid %q: %w", u.Uid, err)
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		return "", "", false, fmt.Errorf("parse postgres gid %q: %w", u.Gid, err)
	}
	// Apply modes before changing ownership: root without CAP_DAC_OVERRIDE
	// loses access to a 0700 directory as soon as it is chowned to postgres,
	// which would make chowning its children fail with EACCES.
	if err := os.Chmod(tmpWork, 0o755); err != nil {
		return "", "", false, fmt.Errorf("chmod %s: %w", tmpWork, err)
	}
	if err := os.Chmod(pgData, 0o700); err != nil {
		return "", "", false, fmt.Errorf("chmod %s: %w", pgData, err)
	}
	if err := os.Chmod(logFile, 0o600); err != nil {
		return "", "", false, fmt.Errorf("chmod %s: %w", logFile, err)
	}
	for _, path := range []string{tmpWork, pgData, logFile} {
		if err := os.Chown(path, uid, gid); err != nil {
			return "", "", false, fmt.Errorf("chown %s to postgres (%d:%d): %w", path, uid, gid, err)
		}
	}
	return pgData, logFile, true, nil
}
