package rotation

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestRotateGFSAndPrunePreservesHardlinks(t *testing.T) {
	backupDir := t.TempDir()
	now := time.Date(2026, 11, 25, 14, 30, 5, 0, time.UTC)

	lastDir := filepath.Join(backupDir, "last")
	if err := os.MkdirAll(lastDir, 0o750); err != nil {
		t.Fatal(err)
	}
	tmpDump := filepath.Join(lastDir, ".tmp-appdb")
	tmpSum := tmpDump + ".sha256"
	if err := os.WriteFile(tmpDump, []byte("dump-payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tmpSum, []byte("deadbeef  appdb\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	latestType := "symlink"
	if runtime.GOOS == "windows" {
		latestType = "hardlink"
	}

	finalLast, err := RotateGFS(backupDir, "appdb", ".sql.gz.age", tmpDump, tmpSum, latestType, now)
	if err != nil {
		t.Fatalf("RotateGFS failed: %v", err)
	}

	dailyPath := filepath.Join(backupDir, "daily", "appdb-20261125.sql.gz.age")
	weeklyPath := filepath.Join(backupDir, "weekly", "appdb-202648.sql.gz.age")
	monthlyPath := filepath.Join(backupDir, "monthly", "appdb-202611.sql.gz.age")

	for _, p := range []string{finalLast, dailyPath, weeklyPath, monthlyPath, dailyPath + ".sha256"} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("expected %s to exist: %v", p, err)
		}
	}

	// Each tier must have its own checksum sidecar naming its own file, so
	// `sha256sum -c` works directly in last/, daily/, weekly/ and monthly/.
	for _, p := range []string{finalLast, dailyPath, weeklyPath, monthlyPath} {
		sidecar := p + ".sha256"
		raw, err := os.ReadFile(sidecar)
		if err != nil {
			t.Fatalf("read %s: %v", sidecar, err)
		}
		want := "deadbeef  " + filepath.Base(p) + "\n"
		if string(raw) != want {
			t.Fatalf("sidecar %s = %q, want %q", sidecar, string(raw), want)
		}
	}

	// Age only the last/ entry beyond KeepMins (e.g. 2 days ago) while keeping daily/ fresh
	oldTime := now.Add(-48 * time.Hour)
	if err := os.Chtimes(finalLast, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(finalLast+".sha256", oldTime, oldTime); err != nil {
		t.Fatal(err)
	}

	removed, err := Prune(backupDir, "appdb", ".sql.gz.age", now, KeepPolicy{
		Mins:   60,
		Days:   7,
		Weeks:  4,
		Months: 6,
	})
	if err != nil {
		t.Fatalf("Prune failed: %v", err)
	}
	if removed != 2 {
		t.Fatalf("expected 2 removed files from last/ (dump + sha256), got %d", removed)
	}

	// Hardlink in daily/ must survive last/ removal intact
	data, err := os.ReadFile(dailyPath)
	if err != nil {
		t.Fatalf("expected daily hardlink to survive: %v", err)
	}
	if string(data) != "dump-payload" {
		t.Fatalf("unexpected daily payload: %q", data)
	}

	// Latest DB backup finder skips storage archives and locates dailyPath
	found, err := FindLatestDatabaseBackup(backupDir, "storage")
	if err != nil {
		t.Fatalf("FindLatestDatabaseBackup failed: %v", err)
	}
	if found != dailyPath {
		t.Fatalf("got latest backup %q, want %q", found, dailyPath)
	}
}

func TestNormalizeChecksumSidecarsFixesLegacyTempNames(t *testing.T) {
	backupDir := t.TempDir()
	lastDir := filepath.Join(backupDir, "last")
	dailyDir := filepath.Join(backupDir, "daily")
	if err := os.MkdirAll(lastDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dailyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	lastData := filepath.Join(lastDir, "appdb-20261229-030000.dump.age")
	dailyData := filepath.Join(dailyDir, "appdb-20261229.dump.age")
	for _, p := range []string{lastData, dailyData} {
		if err := os.WriteFile(p, []byte("payload"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Legacy bug: both sidecars were hardlinked with the temp filename inside.
	legacy := []byte("6c16f257c2446759865e9f867acbe1e060a104746fb1f60f6dacd5c2e6f18fca  .tmp-appdb-20261229-030000.dump.age\n")
	for _, data := range []string{lastData, dailyData} {
		if err := os.WriteFile(data+".sha256", legacy, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	repaired, err := NormalizeChecksumSidecars(backupDir)
	if err != nil {
		t.Fatalf("NormalizeChecksumSidecars failed: %v", err)
	}
	if repaired != 2 {
		t.Fatalf("repaired = %d, want 2", repaired)
	}
	for _, data := range []string{lastData, dailyData} {
		raw, err := os.ReadFile(data + ".sha256")
		if err != nil {
			t.Fatal(err)
		}
		want := "6c16f257c2446759865e9f867acbe1e060a104746fb1f60f6dacd5c2e6f18fca  " + filepath.Base(data) + "\n"
		if string(raw) != want {
			t.Fatalf("sidecar %s = %q, want %q", data+".sha256", string(raw), want)
		}
	}
}

func TestCleanupStaleTempFilesRemovesOnlyOldHiddenTemps(t *testing.T) {
	backupDir := t.TempDir()
	lastDir := filepath.Join(backupDir, "last")
	if err := os.MkdirAll(lastDir, 0o755); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)

	oldDump := filepath.Join(lastDir, ".tmp-appdb-20261127-030000.dump")
	freshDump := filepath.Join(lastDir, ".tmp-appdb-active.dump")
	oldAgeTmp := filepath.Join(lastDir, ".tmp-appdb-old.dump.age.tmp")
	realBackup := filepath.Join(lastDir, "appdb-20261229-030000.dump.age")
	for _, p := range []string{oldDump, freshDump, oldAgeTmp, realBackup} {
		if err := os.WriteFile(p, []byte("payload"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	oldTime := now.Add(-2 * time.Hour)
	for _, p := range []string{oldDump, oldAgeTmp} {
		if err := os.Chtimes(p, oldTime, oldTime); err != nil {
			t.Fatal(err)
		}
	}

	removed, err := CleanupStaleTempFiles(backupDir, time.Hour, now)
	if err != nil {
		t.Fatalf("CleanupStaleTempFiles failed: %v", err)
	}
	if removed != 2 {
		t.Fatalf("removed = %d, want 2", removed)
	}
	for _, p := range []string{oldDump, oldAgeTmp} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("expected stale temp %s to be removed, stat err=%v", p, err)
		}
	}
	for _, p := range []string{freshDump, realBackup} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("expected %s to remain: %v", p, err)
		}
	}
}
