//go:build !linux && !freebsd && !darwin && !windows

package netinfo

import (
	"context"
	"errors"
)

// ListenL2Disc is not implemented on this platform.
func ListenL2Disc(_ context.Context, _ chan<- L2DiscEvent) error {
	return errors.New("passive LLDP/CDP capture is not supported on this platform")
}
