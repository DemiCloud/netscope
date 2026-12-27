//go:build !windows && !linux && !freebsd

package scan

import (
	"context"
	"net"
	"time"
)

// probeSYN6: raw IPv6 TCP is not supported here (no IPV6_RECVHOPLIMIT in the syscall package).
func probeSYN6(context.Context, net.IP, int, time.Duration) SYNProbeInfo { return SYNProbeInfo{} }
