//go:build linux

package netinfo

import (
	"encoding/binary"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// ReadNeighborsV6 dumps the kernel's IPv6 neighbour table over rtnetlink.
func ReadNeighborsV6() []ARPResult {
	b, err := syscall.NetlinkRIB(unix.RTM_GETNEIGH, unix.AF_INET6)
	if err != nil {
		return nil
	}
	msgs, err := syscall.ParseNetlinkMessage(b)
	if err != nil {
		return nil
	}
	return neighborsFromNetlink(msgs)
}

// neighborsFromNetlink decodes RTM_NEWNEIGH messages (struct ndmsg followed
// by NDA_DST and NDA_LLADDR attributes), keeping resolved entries only.
func neighborsFromNetlink(msgs []syscall.NetlinkMessage) []ARPResult {
	const usable = 0x02 | 0x04 | 0x08 | 0x10 | 0x80 // REACHABLE STALE DELAY PROBE PERMANENT
	var out []ARPResult
	for _, m := range msgs {
		if m.Header.Type != unix.RTM_NEWNEIGH || len(m.Data) < ndMsgLen {
			continue
		}
		d := m.Data
		if d[0] != unix.AF_INET6 || binary.NativeEndian.Uint16(d[8:])&usable == 0 {
			continue
		}
		ifIndex := binary.NativeEndian.Uint32(d[4:])
		var dst net.IP
		var mac net.HardwareAddr
		for a := d[ndMsgLen:]; len(a) >= 4; {
			l := int(binary.NativeEndian.Uint16(a[0:]))
			if l < 4 || l > len(a) {
				break
			}
			switch binary.NativeEndian.Uint16(a[2:]) {
			case unix.NDA_DST:
				dst = net.IP(append([]byte(nil), a[4:l]...))
			case unix.NDA_LLADDR:
				mac = net.HardwareAddr(append([]byte(nil), a[4:l]...))
			}
			n := (l + 3) &^ 3
			if n > len(a) {
				break
			}
			a = a[n:]
		}
		typ := "dynamic"
		if binary.NativeEndian.Uint16(d[8:])&0x80 != 0 {
			typ = "static"
		}
		if r, ok := v6Neighbour(dst.String(), mac.String(), typ, ifIndex); ok && len(dst) == 16 {
			out = append(out, r)
		}
	}
	return out
}
