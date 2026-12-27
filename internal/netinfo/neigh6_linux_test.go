//go:build linux

package netinfo

import (
	"encoding/binary"
	"net"
	"syscall"
	"testing"
)

func TestNeighborsFromNetlink(t *testing.T) {
	attr := func(typ uint16, v []byte) []byte { return nlAttr(typ, v) }
	mk := func(state uint16, ip string, mac net.HardwareAddr) syscall.NetlinkMessage {
		d := make([]byte, ndMsgLen)
		d[0] = syscall.AF_INET6
		binary.NativeEndian.PutUint32(d[4:], 3)
		binary.NativeEndian.PutUint16(d[8:], state)
		d = append(d, attr(1, net.ParseIP(ip))...)
		d = append(d, attr(2, mac)...)
		return syscall.NetlinkMessage{Header: syscall.NlMsghdr{Type: 28}, Data: d}
	}
	got := neighborsFromNetlink([]syscall.NetlinkMessage{
		mk(0x02, "2001:db8::5", net.HardwareAddr{0, 0, 0x5e, 0, 0x53, 5}),
		mk(0x20, "2001:db8::6", net.HardwareAddr{0, 0, 0x5e, 0, 0x53, 6}), // FAILED
	})
	if len(got) != 1 || got[0].IP != "2001:db8::5" || got[0].MAC != "00:00:5e:00:53:05" || got[0].IfIndex != 3 {
		t.Errorf("got %+v", got)
	}
}
