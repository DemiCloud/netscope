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
				if ev, ok := dhcpFromEthernet(fr); ok {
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

func hasIPv4(ifc net.Interface) bool {
	addrs, _ := ifc.Addrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil {
			return true
		}
	}
	return false
}
