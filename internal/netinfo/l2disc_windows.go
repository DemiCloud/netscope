//go:build windows

package netinfo

import "context"

// ListenL2Disc captures LLDP and CDP advertisements on every Ethernet adapter
// through Npcap, streaming decoded events to out until ctx is cancelled. It
// fails when Npcap is not installed. Requires elevation.
func ListenL2Disc(ctx context.Context, out chan<- L2DiscEvent) error {
	return pcapCapture(ctx, "lldp/cdp listen", l2DiscFilter(), func(frame []byte) {
		if ev, ok := l2DiscFromEthernet(frame); ok {
			select {
			case out <- ev:
			case <-ctx.Done():
			}
		}
	})
}
