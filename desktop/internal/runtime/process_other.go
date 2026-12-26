//go:build !windows

package runtime

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	goruntime "runtime"
	"strings"
	"syscall"
)

func hideConsoleWindow(_ *exec.Cmd) {}

func processExists(pid int) bool {
	if pid <= 0 {
		return false
	}
	if goruntime.GOOS == "linux" {
		raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		if os.IsNotExist(err) {
			return false
		}
		if err == nil {
			stat := string(raw)
			if idx := strings.LastIndex(stat, ") "); idx >= 0 && len(stat) > idx+2 {
				fields := strings.Fields(stat[idx+2:])
				if len(fields) > 0 && fields[0] == "Z" {
					return false
				}
			}
		}
	}
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

// processExecutablePath returns the running executable for pid, or an error
// when it cannot be determined (callers must then refuse to kill).
func processExecutablePath(pid int) (string, error) {
	if goruntime.GOOS == "linux" {
		return os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	}
	// macOS and other unix: ps comm is the full executable path for
	// processes started with one; anything else simply will not match the
	// recorded helper path and the kill is refused.
	out, err := exec.Command("ps", "-o", "comm=", "-p", fmt.Sprintf("%d", pid)).Output()
	if err != nil {
		return "", err
	}
	path := strings.TrimSpace(string(out))
	if path == "" {
		return "", fmt.Errorf("empty executable path for pid %d", pid)
	}
	return path, nil
}

// processStartIdentity is a stable per-process start token: Linux boot-time
// ticks from /proc, elsewhere the ps start timestamp.
func processStartIdentity(pid int) (string, error) {
	if goruntime.GOOS == "linux" {
		raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		if err != nil {
			return "", err
		}
		stat := string(raw)
		idx := strings.LastIndex(stat, ") ")
		if idx < 0 {
			return "", fmt.Errorf("unparsable /proc stat for pid %d", pid)
		}
		fields := strings.Fields(stat[idx+2:])
		// fields[0] is state (field 3); starttime is field 22.
		if len(fields) <= 19 {
			return "", fmt.Errorf("short /proc stat for pid %d", pid)
		}
		return "linux:" + fields[19], nil
	}
	out, err := exec.Command("ps", "-o", "lstart=", "-p", fmt.Sprintf("%d", pid)).Output()
	if err != nil {
		return "", err
	}
	start := strings.Join(strings.Fields(string(out)), " ")
	if start == "" {
		return "", fmt.Errorf("empty start time for pid %d", pid)
	}
	return "ps:" + start, nil
}
