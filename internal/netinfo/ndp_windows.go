//go:build windows

package netinfo

import (
	"context"
	"time"
)

// ListenNDP captures ICMPv6 Neighbor Solicitation/Advertisement and mDNS
// responses to ff02::fb on every Ethernet adapter through Npcap, streaming
// decoded events to out until ctx is cancelled. It fails when Npcap is not
// installed. Requires elevation.
func ListenNDP(ctx context.Context, out chan<- NDPEvent) error {
	return pcapCapture(ctx, "ndp listen", ndpFilter(), func(frame []byte) {
		if ev, ok := ndpFromEthernet(frame); ok {
			ev.Time = time.Now()
			select {
			case out <- ev:
			case <-ctx.Done():
			}
		}
	})
}
