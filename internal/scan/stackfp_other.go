//go:build !linux

package scan

import (
	"context"
	"net"
	"time"
)

// probeTCPInfo has no unprivileged equivalent on this platform yet.
func probeTCPInfo(context.Context, net.IP, int, time.Duration) SYNProbeInfo {
	return SYNProbeInfo{}
}
