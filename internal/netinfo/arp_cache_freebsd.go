//go:build freebsd

package netinfo

import (
	"fmt"
	"net"
)

// ReadARPTableFull returns the kernel neighbour table (IPv4).
func ReadARPTableFull() []ARPResult { return arpEntries(readBSDRoutes()) }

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
