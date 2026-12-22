//go:build linux

package netinfo

import (
	"fmt"
	"net"
	"os"
	"sync/atomic"
)

var nlSeq atomic.Uint32

// ReadARPTableFull returns the IPv4 neighbour table from /proc/net/arp.
func ReadARPTableFull() []ARPResult {
	b, err := os.ReadFile("/proc/net/arp")
	if err != nil {
		return nil
	}
	return parseProcNetARP(string(b), ifIndexByName)
}

// DeleteARPEntry removes the neighbour entry for an IPv4 address with
// RTM_DELNEIGH. Requires CAP_NET_ADMIN.
func DeleteARPEntry(ipStr string) error {
	ip := net.ParseIP(ipStr).To4()
	if ip == nil {
		return fmt.Errorf("invalid IPv4 address %q", ipStr)
	}
	for _, e := range ReadARPTableFull() {
		if e.IP == ip.String() {
			return nlTransact(buildDelNeigh(int(e.IfIndex), ip, nlSeq.Add(1)))
		}
	}
	return fmt.Errorf("no ARP entry for %s", ipStr)
}

// FlushARPCache deletes all dynamic neighbour entries (only those on
// ifIndex when it is non-zero). Static entries are kept. Requires
// CAP_NET_ADMIN.
func FlushARPCache(ifIndex uint32) error {
	var first error
	for _, e := range ReadARPTableFull() {
		if e.Type == "static" || (ifIndex != 0 && e.IfIndex != ifIndex) {
			continue
		}
		ip := net.ParseIP(e.IP).To4()
		if err := nlTransact(buildDelNeigh(int(e.IfIndex), ip, nlSeq.Add(1))); err != nil && first == nil {
			first = fmt.Errorf("delete %s: %w", e.IP, err)
		}
	}
	return first
}
