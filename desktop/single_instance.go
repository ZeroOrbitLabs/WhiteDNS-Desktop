package main

import (
	"fmt"
	"os"
	"path/filepath"
)

// acquireSingleInstanceLock takes an OS file lock in the config directory.
// The lock is released by the OS when the process exits, however it exits,
// so a crashed instance never blocks the next launch.
func acquireSingleInstanceLock(configDir string) (*os.File, error) {
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(filepath.Join(configDir, ".whitedns-instance.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	locked, err := tryLockFile(file)
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	if !locked {
		_ = file.Close()
		return nil, fmt.Errorf("WhiteDNS Desktop is already running; use the existing window")
	}
	_, _ = fmt.Fprintf(file, "%d\n", os.Getpid())
	return file, nil
}
