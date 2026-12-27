package main

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestDefaultBackupFilenameIsTimestampedJSON(t *testing.T) {
	now := time.Date(2026, time.August, 3, 14, 5, 6, 0, time.UTC)
	if got, want := defaultBackupFilename(now), "whitedns-full-backup-20260803-140506.json"; got != want {
		t.Fatalf("default backup filename = %q, want %q", got, want)
	}
}

func TestBackupFileDialogsRequireAppContext(t *testing.T) {
	app := &App{}
	if _, err := app.SaveBackup(); err == nil {
		t.Fatal("expected save backup to reject a missing app context")
	}
	if _, err := app.SelectBackupFile(); err == nil {
		t.Fatal("expected backup picker to reject a missing app context")
	}
}

func TestWritePrivateFileFixesExistingPermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "backup.json")
	if err := os.WriteFile(path, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePrivateFile(path, []byte("secret")); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); runtime.GOOS != "windows" && perm != 0o600 {
		t.Fatalf("backup permissions = %o, want 600", perm)
	}
	raw, _ := os.ReadFile(path)
	if string(raw) != "secret" {
		t.Fatalf("unexpected content %q", raw)
	}
}

func TestActivityGateAndSingleInstanceLock(t *testing.T) {
	app := &App{}
	release, ok := app.tryAcquireActivity("connection")
	if !ok {
		t.Fatal("first acquire failed")
	}
	if _, ok := app.tryAcquireActivity("parallel-test"); ok {
		t.Fatal("second concurrent activity acquired")
	}
	release()
	if _, ok := app.tryAcquireActivity("parallel-test"); !ok {
		t.Fatal("acquire after release failed")
	}
	dir := t.TempDir()
	first, err := acquireSingleInstanceLock(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	if _, err := acquireSingleInstanceLock(dir); err == nil {
		t.Fatal("second instance lock acquired")
	}
}

func TestImportBackupFileBlockedWhileActivityRunning(t *testing.T) {
	app := quickSetupApp(t)
	app.ctx = context.Background()
	release, ok := app.tryAcquireActivity("connection")
	if !ok {
		t.Fatal("activity slot unexpectedly taken")
	}
	defer release()
	if _, err := app.ImportBackupFile(); err == nil || !strings.Contains(err.Error(), "another connection activity is already starting") {
		t.Fatalf("backup restore must be blocked by the activity slot, got %v", err)
	}
}

func TestRestoreBackupFromReaderRejectedWhileConnected(t *testing.T) {
	app := quickSetupApp(t)
	backup, err := app.store.ExportBackup(app.state)
	if err != nil {
		t.Fatal(err)
	}
	app.state.Runtime.Status = "connected"
	app.state.ConnectionProfiles[0].Name = "live"
	if _, err := app.restoreBackupFromReader(strings.NewReader(backup)); err == nil {
		t.Fatal("restore while connected must be rejected")
	}
	if app.state.ConnectionProfiles[0].Name != "live" {
		t.Fatal("rejected restore replaced live state")
	}
	app.state.Runtime.Status = "disconnected"
	if _, err := app.restoreBackupFromReader(strings.NewReader(backup)); err != nil {
		t.Fatalf("restore while disconnected failed: %v", err)
	}
}
