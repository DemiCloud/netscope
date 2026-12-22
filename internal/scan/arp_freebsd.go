//go:build freebsd

package scan

import (
	"net"
	"sync"
	"time"

	"github.com/demicloud/net-scope/internal/netinfo"
)

// batchARP sends an ARP request for every IP in ips on iface through a BPF
// device and collects replies until the timeout. It returns nil when the
// device cannot be opened (no root, no IPv4 address, not Ethernet).
func batchARP(iface *net.Interface, ips []net.IP, timeout time.Duration) map[string]net.HardwareAddr {
	var src net.IP
	if addrs, err := iface.Addrs(); err == nil {
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil {
				src = n.IP.To4()
				break
			}
		}
	}
	if src == nil || len(iface.HardwareAddr) != 6 {
		return nil
	}
	c, err := netinfo.OpenBPF(iface.Name, arpFilter(), false)
	if err != nil {
		return nil
	}
	defer c.Close()

	macs := make(map[string]net.HardwareAddr)
	var mu sync.Mutex
	done := make(chan struct{})
	deadline := time.Now().Add(timeout)

	go func() {
		defer close(done)
		for time.Now().Before(deadline) {
			fr, err := c.ReadFrame()
			if err != nil {
				return
			}
			if fr == nil {
				continue
			}
			if ip, mac, ok := parseARPReply(fr); ok {
				mu.Lock()
				macs[ip.String()] = mac
				mu.Unlock()
			}
		}
	}()

	for _, ip := range ips {
		if ip.To4() == nil {
			continue
		}
		_ = c.WriteFrame(buildARPRequest(iface.HardwareAddr, src, ip))
	}

	<-done
	mu.Lock()
	defer mu.Unlock()
	return macs
}
