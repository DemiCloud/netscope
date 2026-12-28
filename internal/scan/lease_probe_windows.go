package scan

import (
	"encoding/binary"
	"net"
	"syscall"
	"unsafe"
)

var procResolveIPNetEntry2 = syscall.NewLazyDLL("iphlpapi.dll").NewProc("ResolveIpNetEntry2")

// arpOwner asks by ARP who holds ip on the interface ifname.
// ResolveIpNetEntry2 flushes the cached neighbour first, so the answer is
// fresh; SendARP would return a stale entry for an address a host has left.
func arpOwner(ifname string, ip net.IP) net.HardwareAddr {
	iface, err := net.InterfaceByName(ifname)
	ip4 := ip.To4()
	if err != nil || ip4 == nil {
		return nil
	}
	// MIB_IPNET_ROW2: SOCKADDR_INET (28 bytes), InterfaceIndex, InterfaceLuid,
	// PhysicalAddress[32], PhysicalAddressLength, then state and timers. The
	// uint64 array gives the alignment the LUID needs.
	var buf [11]uint64
	row := (*[88]byte)(unsafe.Pointer(&buf))
	binary.LittleEndian.PutUint16(row[0:], syscall.AF_INET)
	copy(row[4:8], ip4)
	binary.LittleEndian.PutUint32(row[28:], uint32(iface.Index))
	if r, _, _ := procResolveIPNetEntry2.Call(uintptr(unsafe.Pointer(&buf)), 0); r != 0 {
		return nil
	}
	if binary.LittleEndian.Uint32(row[72:]) != 6 {
		return nil
	}
	return append(net.HardwareAddr(nil), row[40:46]...)
}
