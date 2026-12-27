package main

import (
	"fmt"
	"io"
	"path/filepath"
	goruntime "runtime"

	"os"
	"strings"
	"time"
	"whitedns-desktop/internal/model"

	wailsruntime "github.com/wailsapp/wails/v2/pkg/runtime"
)

const maxBackupFileBytes int64 = 1 << 30

func (a *App) SaveBackup() (string, error) {
	if a.ctx == nil {
		return "", fmt.Errorf("file picker is unavailable")
	}
	rawText, err := a.ExportBackup()
	if err != nil {
		return "", err
	}
	path, err := wailsruntime.SaveFileDialog(a.ctx, wailsruntime.SaveDialogOptions{
		Title:           "Save WhiteDNS full backup",
		DefaultFilename: defaultBackupFilename(time.Now()),
		Filters: []wailsruntime.FileFilter{
			{DisplayName: "WhiteDNS backup (*.json)", Pattern: "*.json"},
			{DisplayName: "All files", Pattern: "*"},
		},
	})
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(path) == "" {
		return "", nil
	}
	if err := writePrivateFile(path, []byte(strings.TrimSpace(rawText)+"\n")); err != nil {
		return "", fmt.Errorf("save backup: %w", err)
	}
	return path, nil
}

func (a *App) SelectBackupFile() (string, error) {
	if a.ctx == nil {
		return "", fmt.Errorf("file picker is unavailable")
	}
	path, err := wailsruntime.OpenFileDialog(a.ctx, wailsruntime.OpenDialogOptions{
		Title: "Open WhiteDNS full backup",
		Filters: []wailsruntime.FileFilter{
			{DisplayName: "WhiteDNS backup (*.json)", Pattern: "*.json"},
			{DisplayName: "All files", Pattern: "*"},
		},
	})
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(path) == "" {
		return "", nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("open backup: %w", err)
	}
	if info.IsDir() {
		return "", fmt.Errorf("backup path must be a file")
	}
	if info.Size() > maxBackupFileBytes {
		return "", fmt.Errorf("backup file is too large (over %d MB); use Restore from file instead", maxBackupFileBytes>>20)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read backup: %w", err)
	}
	return string(raw), nil
}

func defaultBackupFilename(now time.Time) string {
	return "whitedns-full-backup-" + now.Format("20060102-150405") + ".json"
}

// ImportBackupFile restores directly from a chosen file in Go, streaming the
// JSON. The text path (SelectBackupFile + textarea + IPC string) cannot carry
// large legitimate backups, which previously failed as "too large".
func (a *App) ImportBackupFile() (model.AppState, error) {
	if a.ctx == nil {
		return a.GetAppState(), fmt.Errorf("file picker is unavailable")
	}
	// Hold the connection activity slot for the whole restore (picker
	// included) so a connection/test cannot start from the old state
	// while the backup is being read, or from a half-replaced state.
	release, ok := a.tryAcquireActivity("backup-restore")
	if !ok {
		return a.GetAppState(), fmt.Errorf("another connection activity is already starting")
	}
	defer release()
	if !a.backupRestoreAllowed() {
		return a.GetAppState(), fmt.Errorf("backup can only be restored while disconnected")
	}
	path, err := wailsruntime.OpenFileDialog(a.ctx, wailsruntime.OpenDialogOptions{
		Title: "Open WhiteDNS full backup",
		Filters: []wailsruntime.FileFilter{
			{DisplayName: "WhiteDNS backup (*.json)", Pattern: "*.json"},
			{DisplayName: "All files", Pattern: "*"},
		},
	})
	if err != nil {
		return a.GetAppState(), err
	}
	if strings.TrimSpace(path) == "" {
		return a.GetAppState(), nil
	}
	file, err := os.Open(path)
	if err != nil {
		return a.GetAppState(), fmt.Errorf("open backup: %w", err)
	}
	defer file.Close()
	return a.restoreBackupFromReader(file)
}

// restoreBackupFromReader imports and applies a backup in one critical
// section. ImportBackupReader persists to the store (and writes resolver
// files) itself, so the disconnected re-check must happen before it runs,
// under the same lock that connection start uses to publish its status —
// otherwise a connection that started while the picker was open would have
// its on-disk state replaced underneath it.
func (a *App) restoreBackupFromReader(reader io.Reader) (model.AppState, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.state.Runtime.Status != model.RuntimeDisconnected && a.state.Runtime.Status != model.RuntimeFailed {
		return model.CloneAppState(a.state), fmt.Errorf("backup can only be restored while disconnected")
	}
	next, err := a.store.ImportBackupReader(reader, maxBackupFileBytes)
	if err != nil {
		return model.CloneAppState(a.state), err
	}
	a.state = next
	return model.CloneAppState(a.state), nil
}

func (a *App) backupRestoreAllowed() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.state.Runtime.Status == model.RuntimeDisconnected || a.state.Runtime.Status == model.RuntimeFailed
}

// writePrivateFile writes sensitive plaintext (backups contain keys) with
// 0600 permissions even when the destination file already exists with wider
// permissions: WriteFile's mode only applies to newly created files.
func writePrivateFile(path string, data []byte) error {
	if goruntime.GOOS == "windows" {
		if info, err := os.Stat(path); err == nil && !info.IsDir() {
			_ = os.Chmod(path, 0o600)
		}
		return os.WriteFile(path, data, 0o600)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".whitedns-private-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}
