//go:build freebsd || linux || darwin

package netinfo

import (
	"net"
	"sync"
	"time"
)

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

// readARPSnapshot is replaced in tests.
var readARPSnapshot = ReadARPTable

// LookupARPCache returns the cached MAC for ip, or nil. Scans call this once
// per host, so the table dump is reused: for two seconds on a hit, but only
// briefly on a miss, because a host that has just answered is newly added.
func LookupARPCache(ip net.IP) net.HardwareAddr {
	ip4 := ip.To4()
	if ip4 == nil {
		return nil
	}
	arpMu.Lock()
	defer arpMu.Unlock()
	age := time.Since(arpAt)
	if arpCache == nil || age > 2*time.Second || (arpCache[ip4.String()] == nil && age > 100*time.Millisecond) {
		arpCache = readARPSnapshot()
		arpAt = time.Now()
	}
	return arpCache[ip4.String()]
}
