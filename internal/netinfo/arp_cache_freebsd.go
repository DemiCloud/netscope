//go:build freebsd

package netinfo

import (
	"fmt"
	"net"
	"syscall"
)

// ReadARPTableFull returns the kernel neighbour table (IPv4). FreeBSD keeps it
// apart from the routing table, so it needs its own dump (NET_RT_FLAGS with
// RTF_LLINFO, as arp(8) does).
func ReadARPTableFull() []ARPResult {
	rs := fetchBSDRoutes(syscall.NET_RT_FLAGS, bsdRTFLLInfo)
	for i := range rs {
		rs[i].Flags |= bsdRTFLLInfo // everything in this dump is a neighbour
	}
	return arpEntries(rs)
}

// DeleteARPEntry removes the neighbour entry for an IPv4 address (`arp -d`).
// Requires root.
func DeleteARPEntry(ipStr string) error {
	if net.ParseIP(ipStr).To4() == nil {
		return fmt.Errorf("invalid IPv4 address %q", ipStr)
	}
	_, err := runCmd("arp", "-d", ipStr)
	return err
}

// FlushARPCache deletes every dynamic neighbour entry (`arp -d -a`). The
// ifIndex argument is ignored. Requires root.
func FlushARPCache(_ uint32) error {
	_, err := runCmd("arp", "-d", "-a")
	return err
}
