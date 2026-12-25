//go:build windows

package sensor

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

// Windows reports unix-socket files as reparse points without ModeSocket, so
// the stale-socket check cannot tell them apart; the dial test still guards.
func isSocket(os.FileInfo) bool { return true }

func applyGroup(string, string, string) error {
	return errors.New("socket_group is not supported on Windows")
}

// lockSocket takes an exclusive lock beside the socket so two daemons starting
// together cannot both pass the stale-socket check. Windows drops it when the
// process exits.
func lockSocket(path string) (*os.File, error) {
	f, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	ol := new(windows.Overlapped)
	if err := windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, ol); err != nil {
		f.Close()
		return nil, fmt.Errorf("a sensor is already running on %s", path)
	}
	return f, nil
}
