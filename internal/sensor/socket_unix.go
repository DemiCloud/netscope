//go:build !windows

package sensor

import (
	"fmt"
	"os"
	"os/user"
	"strconv"
	"syscall"
)

func isSocket(fi os.FileInfo) bool { return fi.Mode()&os.ModeSocket != 0 }

// applyGroup gives group access to the socket directory and the socket.
func applyGroup(dir, sock, group string) error {
	g, err := user.LookupGroup(group)
	if err != nil {
		return err
	}
	gid, err := strconv.Atoi(g.Gid)
	if err != nil {
		return err
	}
	if err := os.Chown(dir, -1, gid); err != nil {
		return err
	}
	return os.Chown(sock, -1, gid)
}

// lockSocket takes an exclusive advisory lock beside the socket so two
// daemons starting together cannot both pass the stale-socket check. The OS
// drops it when the process exits, however it exits.
func lockSocket(path string) (*os.File, error) {
	f, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("a sensor is already running on %s", path)
	}
	return f, nil
}
