//go:build freebsd

package netinfo

import (
	"net"
	"sync"
	"time"
)

// ReadARPTableFull returns the kernel neighbour table (IPv4).
func ReadARPTableFull() []ARPResult { return arpEntries(readBSDRoutes()) }

// ReadARPTable returns the kernel ARP table as IP string to MAC.
func ReadARPTable() map[string]net.HardwareAddr {
	out := make(map[string]net.HardwareAddr)
	for _, e := range ReadARPTableFull() {
		if mac, err := net.ParseMAC(e.MAC); err == nil {
			out[e.IP] = mac
		}
	}
	return out
}

var (
	arpMu    sync.Mutex
	arpAt    time.Time
	arpCache map[string]net.HardwareAddr
)

// LookupARPCache returns the cached MAC for ip, or nil. The table is dumped
// at most once every two seconds, since scans call this once per host.
func LookupARPCache(ip net.IP) net.HardwareAddr {
	ip4 := ip.To4()
	if ip4 == nil {
		return nil
	}
	arpMu.Lock()
	defer arpMu.Unlock()
	if arpCache == nil || time.Since(arpAt) > 2*time.Second {
		arpCache = ReadARPTable()
		arpAt = time.Now()
	}
	return arpCache[ip4.String()]
}
