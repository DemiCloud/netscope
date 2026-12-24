//go:build !linux && !freebsd && !darwin

package netinfo

import (
	"context"
	"errors"
)

// ListenNDP is not implemented here. Windows has no raw layer-2 capture
// without a driver (Npcap) or CGo, and an ICMPv6 raw socket would not deliver
// the neighbor messages with their link-layer source needed for MAC evidence.
func ListenNDP(_ context.Context, _ chan<- NDPEvent) error {
	return errors.New("passive NDP capture is not supported on this platform")
}
