//go:build linux

package netinfo

import (
	"encoding/binary"
	"testing"

	"golang.org/x/sys/unix"
)

func u32(v uint32) []byte {
	b := make([]byte, 4)
	binary.NativeEndian.PutUint32(b, v)
	return b
}

// fixtureRoute builds one RTM_NEWROUTE message.
func fixtureRoute(dstLen, table, proto, rtype byte, attrs ...[]byte) []byte {
	body := make([]byte, rtMsgLen)
	body[0], body[1], body[4], body[5], body[7] = unix.AF_INET, dstLen, table, proto, rtype
	for _, a := range attrs {
		body = append(body, a...)
	}
	msg := make([]byte, nlmsgHdrLen+len(body))
	binary.NativeEndian.PutUint32(msg[0:], uint32(len(msg)))
	binary.NativeEndian.PutUint16(msg[4:], unix.RTM_NEWROUTE)
	copy(msg[nlmsgHdrLen:], body)
	return msg
}

func TestParseRouteDump(t *testing.T) {
	old := ifNameByIndex
	ifNameByIndex = func(i uint32) string { return map[uint32]string{2: "eth0"}[i] }
	defer func() { ifNameByIndex = old }()

	var buf []byte
	// default via 192.0.2.1 dev eth0 proto dhcp metric 100
	buf = append(buf, fixtureRoute(0, unix.RT_TABLE_MAIN, unix.RTPROT_DHCP, unix.RTN_UNICAST,
		nlAttr(unix.RTA_GATEWAY, []byte{192, 0, 2, 1}), nlAttr(unix.RTA_OIF, u32(2)),
		nlAttr(unix.RTA_PRIORITY, u32(100)))...)
	// 192.0.2.0/24 dev eth0 proto kernel (table via RTA_TABLE)
	buf = append(buf, fixtureRoute(24, 0, unix.RTPROT_KERNEL, unix.RTN_UNICAST,
		nlAttr(unix.RTA_DST, []byte{192, 0, 2, 0}), nlAttr(unix.RTA_OIF, u32(2)),
		nlAttr(unix.RTA_TABLE, u32(unix.RT_TABLE_MAIN)))...)
	// local table route: skipped
	buf = append(buf, fixtureRoute(32, unix.RT_TABLE_LOCAL, unix.RTPROT_KERNEL, unix.RTN_LOCAL,
		nlAttr(unix.RTA_DST, []byte{127, 0, 0, 1}))...)
	done := make([]byte, nlmsgHdrLen)
	binary.NativeEndian.PutUint32(done, nlmsgHdrLen)
	binary.NativeEndian.PutUint16(done[4:], unix.NLMSG_DONE)
	buf = append(buf, done...)

	got, isDone := parseRouteDump(buf)
	if !isDone || len(got) != 2 {
		t.Fatalf("done=%v entries=%d, want true/2: %+v", isDone, len(got), got)
	}
	d := got[0]
	if d.Dest != "0.0.0.0" || d.Mask != "0.0.0.0" || d.Gateway != "192.0.2.1" || d.Interface != "eth0" ||
		d.IfIndex != 2 || d.Protocol != "dhcp" || d.Metric != 100 || d.Type != "indirect" {
		t.Errorf("default route wrong: %+v", d)
	}
	k := got[1]
	if k.Dest != "192.0.2.0" || k.Mask != "255.255.255.0" || k.Protocol != "kernel" || k.Type != "direct" {
		t.Errorf("connected route wrong: %+v", k)
	}
}

func TestRouteProtoName(t *testing.T) {
	if routeProtoName(unix.RTPROT_STATIC) != "static" || routeProtoName(250) != "250" {
		t.Error("unexpected protocol names")
	}
}
