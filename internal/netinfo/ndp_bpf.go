//go:build freebsd || darwin

package netinfo

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"
)

// ListenNDP captures ICMPv6 Neighbor Solicitation/Advertisement and mDNS
// responses to ff02::fb with BPF on every up, non-loopback Ethernet interface
// and streams the decoded events to out until ctx is cancelled. Interfaces are
// in promiscuous mode only while the capture runs. Requires root.
func ListenNDP(ctx context.Context, out chan<- NDPEvent) error {
	ifaces, err := net.Interfaces()
	if err != nil {
		return fmt.Errorf("ndp listen: %w", err)
	}
	var conns []*BPFConn
	var lastErr error
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 || len(ifc.HardwareAddr) != 6 {
			continue
		}
		c, err := OpenBPF(ifc.Name, ndpFilter(), true)
		if err != nil {
			lastErr = err
			continue
		}
		conns = append(conns, c)
	}
	if len(conns) == 0 {
		if lastErr == nil {
			lastErr = errors.New("no suitable Ethernet interface found")
		}
		return fmt.Errorf("ndp listen: %w", lastErr)
	}
	for _, c := range conns {
		go func(c *BPFConn) {
			defer c.Close()
			for ctx.Err() == nil {
				fr, err := c.ReadFrame()
				if err != nil {
					return
				}
				if fr == nil {
					continue
				}
				if ev, ok := ndpFromEthernet(fr); ok {
					ev.Time = time.Now()
					select {
					case out <- ev:
					case <-ctx.Done():
						return
					}
				}
			}
		}(c)
	}
	return nil
}
