//go:build freebsd

package netinfo

import (
	"context"
	"os/exec"
	"time"
)

// SocketsSupported reports whether sockstat(1) is available.
func SocketsSupported() bool {
	_, err := exec.LookPath("sockstat")
	return err == nil
}

// ReadSockets returns the IPv4/IPv6 TCP and UDP sockets from sockstat(1),
// which also resolves the owning PID and process name. Read-only.
func ReadSockets() []SocketEntry {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "sockstat", "-4", "-6", "-c", "-l", "-s").Output()
	if err != nil {
		return nil
	}
	return parseSockstat(string(out))
}
