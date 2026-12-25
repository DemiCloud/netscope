//go:build linux

package netinfo

import (
	"encoding/binary"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func TestBuildDelNeigh(t *testing.T) {
	b := buildDelNeigh(3, []byte{192, 0, 2, 7}, 9)
	if got := int(binary.NativeEndian.Uint32(b)); got != len(b) || len(b) != 16+12+8 {
		t.Fatalf("len=%d header says %d", len(b), got)
	}
	if binary.NativeEndian.Uint16(b[4:]) != unix.RTM_DELNEIGH {
		t.Error("wrong type")
	}
	if b[16] != unix.AF_INET || binary.NativeEndian.Uint32(b[20:]) != 3 {
		t.Error("bad ndmsg")
	}
	if binary.NativeEndian.Uint16(b[30:]) != unix.NDA_DST || b[32] != 192 || b[35] != 7 {
		t.Errorf("bad attr % x", b[28:])
	}
}

func TestBuildDelRoute(t *testing.T) {
	b := buildDelRoute([]byte{198, 51, 100, 0}, 24, []byte{192, 0, 2, 1}, 1)
	if len(b) != 16+12+8+8 || b[17] != 24 {
		t.Fatalf("unexpected message % x", b)
	}
	d := buildDelRoute(nil, 0, []byte{192, 0, 2, 1}, 1)
	if len(d) != 16+12+8 {
		t.Fatalf("default route len %d", len(d))
	}
}

func TestBuildAddRoute(t *testing.T) {
	b := buildAddRoute([]byte{198, 51, 100, 0}, 24, []byte{192, 0, 2, 1}, 50, 1)
	if len(b) != 16+12+8+8+8 || b[17] != 24 || b[16+7] != 1 {
		t.Fatalf("unexpected message % x", b)
	}
	if got := binary.NativeEndian.Uint16(b[4:]); got != 24 { // RTM_NEWROUTE
		t.Fatalf("type = %d", got)
	}
	if got := binary.NativeEndian.Uint16(b[6:]); got&0x600 != 0x600 { // NLM_F_CREATE|NLM_F_EXCL
		t.Fatalf("flags = %#x", got)
	}
	if d := buildAddRoute(nil, 0, []byte{192, 0, 2, 1}, 0, 1); len(d) != 16+12+8 {
		t.Fatalf("default route without metric len %d", len(d))
	}
}

func TestAddRouteEntryRejectsBadTarget(t *testing.T) {
	for _, bad := range []string{"", "x", "198.51.100.0|255.255.255.0|0.0.0.0", "198.51.100.0|255.255.255.0|192.0.2.1|x"} {
		if err := AddRouteEntry(bad); err == nil {
			t.Errorf("%q should fail", bad)
		}
	}
}

func TestParseRouteTarget(t *testing.T) {
	dst, p, gw, err := parseRouteTarget("198.51.100.0|255.255.255.0|192.0.2.1")
	if err != nil || dst.String() != "198.51.100.0" || p != 24 || gw.String() != "192.0.2.1" {
		t.Errorf("got %v %d %v %v", dst, p, gw, err)
	}
	_, p, gw, err = parseRouteTarget("0.0.0.0|0.0.0.0|0.0.0.0")
	if err != nil || p != 0 || gw != nil {
		t.Errorf("default/direct: %d %v %v", p, gw, err)
	}
	for _, bad := range []string{"x", "192.0.2.0|255.0.255.0|192.0.2.1", "a|b|c"} {
		if _, _, _, err := parseRouteTarget(bad); err == nil {
			t.Errorf("%q should fail", bad)
		}
	}
}

func TestNlAckError(t *testing.T) {
	mk := func(code int32) []byte {
		b := make([]byte, 36)
		binary.NativeEndian.PutUint32(b, 36)
		binary.NativeEndian.PutUint16(b[4:], unix.NLMSG_ERROR)
		binary.NativeEndian.PutUint32(b[16:], uint32(code))
		return b
	}
	if err := nlAckError(mk(0)); err != nil {
		t.Errorf("ack: %v", err)
	}
	if err := nlAckError(mk(-int32(syscall.ENOENT))); err != syscall.ENOENT {
		t.Errorf("got %v", err)
	}
	if nlAckError(nil) == nil {
		t.Error("empty reply must error")
	}
}
