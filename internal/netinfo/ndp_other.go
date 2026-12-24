//go:build !linux && !freebsd && !darwin && !windows

package netinfo

import (
	"context"
	"errors"
)

// ListenNDP is not implemented on this platform.
func ListenNDP(_ context.Context, _ chan<- NDPEvent) error {
	return errors.New("passive NDP capture is not supported on this platform")
}
