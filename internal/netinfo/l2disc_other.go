//go:build !linux && !freebsd && !darwin

package netinfo

import (
	"context"
	"errors"
)

// ListenL2Disc is not implemented here. Windows has no raw layer-2 capture
// without a driver (Npcap) or CGo; the passive DHCP socket sees IP only.
func ListenL2Disc(_ context.Context, _ chan<- L2DiscEvent) error {
	return errors.New("passive LLDP/CDP capture is not supported on this platform")
}
