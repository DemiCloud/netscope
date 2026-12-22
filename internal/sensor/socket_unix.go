//go:build !windows

package sensor

import (
	"os"
	"os/user"
	"strconv"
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
