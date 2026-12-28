//go:build !windows

package scan

import (
	"net"
	"time"
)

// arpOwner asks by ARP who holds ip on the interface ifname.
func arpOwner(ifname string, ip net.IP) (mac net.HardwareAddr) {
	iface, err := net.InterfaceByName(ifname)
	if err != nil {
		return nil
	}
	defer func() { _ = recover() }()
	return batchARP(iface, []net.IP{ip}, time.Second)[ip.String()]
}
