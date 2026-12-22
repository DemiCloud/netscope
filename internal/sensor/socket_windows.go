//go:build windows

package sensor

import (
	"errors"
	"os"
)

// Windows reports unix-socket files as reparse points without ModeSocket, so
// the stale-socket check cannot tell them apart; the dial test still guards.
func isSocket(os.FileInfo) bool { return true }

func applyGroup(string, string, string) error {
	return errors.New("socket_group is not supported on Windows")
}
