//go:build !windows && !freebsd && !linux && !darwin

package netinfo

import (
	"context"
	"fmt"
)

// ListenDHCP is not implemented on this platform.
func ListenDHCP(_ context.Context, _ chan<- DHCPEvent) error {
	return fmt.Errorf("passive DHCP capture is not supported on this platform")
}
