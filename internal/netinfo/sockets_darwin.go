//go:build darwin

package netinfo

import (
	"context"
	"os/exec"
	"time"
)

// SocketsSupported reports whether lsof(8) is available.
func SocketsSupported() bool {
	_, err := exec.LookPath("lsof")
	return err == nil
}

// ReadSockets returns TCP/UDP sockets from lsof(8) field output, including
// the owning PID and command. Without root only the caller's own processes
// are visible. Read-only.
func ReadSockets() []SocketEntry {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "lsof", "-nP", "-i", "-FpcPtnT").Output()
	if err != nil && len(out) == 0 { // lsof exits 1 when some files are unreadable
		return nil
	}
	return parseLsofFields(string(out))
}
