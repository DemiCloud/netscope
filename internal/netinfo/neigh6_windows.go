//go:build windows

package netinfo

import (
	"encoding/binary"
	"unsafe"
)

var (
	procGetIpNetTable2 = iphlpapi.NewProc("GetIpNetTable2")
	procFreeMibTable   = iphlpapi.NewProc("FreeMibTable")
)

// ReadNeighborsV6 reads the Windows IPv6 neighbour cache (GetIpNetTable2).
func ReadNeighborsV6() []ARPResult {
	var p unsafe.Pointer
	if r, _, _ := procGetIpNetTable2.Call(23, uintptr(unsafe.Pointer(&p))); r != 0 || p == nil {
		return nil
	}
	defer procFreeMibTable.Call(uintptr(p))
	n := int(*(*uint32)(p))
	buf := unsafe.Slice((*byte)(p), 8+n*88)
	return parseIPNetTable2(buf, binary.LittleEndian)
}
