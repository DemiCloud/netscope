package scan

import (
	"net"
	"sync"
)

// knownHosts is the sensor's set of every host it has evidence for, from any
// source: scan replies, ARP, DHCP, mDNS/SSDP/WSD announcements, services. An
// address that was only probed and never answered is not in it. It persists
// across scans, like the service registry.
type knownHosts struct {
	mu  sync.Mutex
	ips map[string]struct{}
}

// unicastHost reports whether s is a usable unicast host address.
func unicastHost(s string) bool {
	ip := net.ParseIP(s)
	if ip == nil || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLoopback() ||
		ip.IsLinkLocalMulticast() || ip.Equal(net.IPv4bcast) {
		return false
	}
	return true
}

// observe records the hosts msg proves exist and, when the set grew, stamps
// msg.KnownHosts with the new total. The total only grows, so a client keeps
// the largest value it has seen.
func (k *knownHosts) observe(m *ServiceMsg) {
	var ips []string
	if m.Result != nil && m.Result.Alive {
		ips = append(ips, m.Result.IP.String())
	}
	if m.ARPEntry != nil {
		ips = append(ips, m.ARPEntry.IP)
	}
	if m.BcastSvc != nil {
		ips = append(ips, m.BcastIP)
	}
	if m.MDNSView != nil {
		ips = append(ips, m.MDNSView.IP)
	}
	if m.SSDPView != nil {
		ips = append(ips, m.SSDPView.IP)
	}
	if m.WSDView != nil {
		ips = append(ips, m.WSDView.IP)
	}
	if m.SvcUpdate != nil {
		ips = append(ips, m.SvcUpdate.IP)
	}
	if d := m.DHCP; d != nil {
		ips = append(ips, d.ClientIP, d.OfferedIP)
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	grew := false
	for _, s := range ips {
		if !unicastHost(s) {
			continue
		}
		if k.ips == nil {
			k.ips = map[string]struct{}{}
		}
		if _, ok := k.ips[s]; !ok {
			k.ips[s] = struct{}{}
			grew = true
		}
	}
	if grew {
		m.KnownHosts = len(k.ips)
	}
}
