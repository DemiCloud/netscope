//go:build !windows

package scan

import (
	"context"
	"net"
	"time"
)

// ping6Native is the Windows-only unprivileged IPv6 ping; elsewhere ping6
// uses its own sockets.
func ping6Native(context.Context, net.IP, string, time.Duration) (time.Duration, uint8, bool, bool) {
	return 0, 0, false, false
}
