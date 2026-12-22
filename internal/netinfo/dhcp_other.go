//go:build !windows && !freebsd

package netinfo

import (
	"context"
	"fmt"
)

// ListenDHCP is not implemented on this platform (Windows and FreeBSD only).
func ListenDHCP(_ context.Context, _ chan<- DHCPEvent) error {
	return fmt.Errorf("passive DHCP capture is not supported on this platform")
}
