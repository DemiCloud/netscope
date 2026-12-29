//go:build !windows && !freebsd && !linux && !darwin

package netinfo

import (
	"context"
	"fmt"
	"net"
)

// ListenDHCP is not implemented on this platform.
func ListenDHCP(_ context.Context, _ chan<- DHCPEvent) error {
	return fmt.Errorf("passive DHCP capture is not supported on this platform")
}

func openDHCPProbe(context.Context, net.Interface, chan<- DHCPEvent) (func([]byte) error, error) {
	return nil, fmt.Errorf("DHCP test is not supported on this platform")
}
