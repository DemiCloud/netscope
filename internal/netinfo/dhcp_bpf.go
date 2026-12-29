//go:build freebsd || darwin

package netinfo

import (
	"context"
	"errors"
	"fmt"
	"net"
)

// ListenDHCP captures DHCP traffic (UDP 67/68) with BPF on every up,
// non-loopback Ethernet interface that has an IPv4 address, and streams the
// decoded events to out until ctx is cancelled. Interfaces are in
// promiscuous mode only while the capture runs. Requires root.
func ListenDHCP(ctx context.Context, out chan<- DHCPEvent) error {
	ifaces, err := net.Interfaces()
	if err != nil {
		return fmt.Errorf("dhcp listen: %w", err)
	}
	var conns []*BPFConn
	var lastErr error
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 || len(ifc.HardwareAddr) != 6 || !hasIPv4(ifc) {
			continue
		}
		c, err := OpenBPF(ifc.Name, dhcpFilter(), true)
		if err != nil {
			lastErr = err
			continue
		}
		conns = append(conns, c)
	}
	if len(conns) == 0 {
		if lastErr == nil {
			lastErr = errors.New("no suitable IPv4 Ethernet interface found")
		}
		return fmt.Errorf("dhcp listen: %w", lastErr)
	}
	for _, c := range conns {
		go readDHCPBPF(ctx, c, out)
	}
	return nil
}

// openDHCPProbe sends on one interface and streams what it receives to out
// until ctx is cancelled.
func openDHCPProbe(ctx context.Context, ifc net.Interface, out chan<- DHCPEvent) (func([]byte) error, error) {
	c, err := OpenBPF(ifc.Name, dhcpFilter(), false)
	if err != nil {
		return nil, err
	}
	go readDHCPBPF(ctx, c, out)
	return func(payload []byte) error {
		return c.WriteFrame(dhcpBroadcastFrame(ifc.HardwareAddr, payload))
	}, nil
}

// readDHCPBPF streams decoded messages until ctx is done, then closes c.
func readDHCPBPF(ctx context.Context, c *BPFConn, out chan<- DHCPEvent) {
	defer c.Close()
	for ctx.Err() == nil {
		fr, err := c.ReadFrame()
		if err != nil {
			return
		}
		if fr == nil {
			continue
		}
		if ev, ok := dhcpFromEthernet(fr); ok {
			select {
			case out <- ev:
			case <-ctx.Done():
				return
			}
		}
	}
}
