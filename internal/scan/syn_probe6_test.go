//go:build linux || freebsd

package scan

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestParseSYNReply6(t *testing.T) {
	seg := make([]byte, 24)
	seg[2], seg[3] = 0xC0, 0x01 // dst port 49153
	seg[12] = 6 << 4
	seg[13] = 0x12
	seg[14], seg[15] = 0xFF, 0xFF
	copy(seg[20:], []byte{2, 4, 5, 0xB4})
	ok := func(p uint16) bool { return p == 49153 }
	r, good := parseSYNReply6(seg, 64, ok)
	if !good || r.ttl != 64 || r.win != 65535 || r.opts != "MSS(1460)" {
		t.Fatalf("got %+v ok=%v", r, good)
	}
	if _, good := parseSYNReply6(seg, 64, func(uint16) bool { return false }); good {
		t.Error("port filter ignored")
	}
	seg[13] = 0x04 // RST
	if _, good := parseSYNReply6(seg, 64, ok); good {
		t.Error("accepted a non SYN-ACK")
	}
	if _, good := parseSYNReply6(seg[:10], 64, ok); good {
		t.Error("accepted a short segment")
	}
}

func TestBuildSYNSegment(t *testing.T) {
	for i := range synVariants {
		seg := buildSYNSegment(50000, 80, 1, i)
		if len(seg) != 20+len(synVariants[i].opts) || int(seg[12]>>4)*4 != len(seg) || seg[13] != 0x02 {
			t.Errorf("variant %d: bad segment %x", i, seg)
		}
	}
}

// TestProbeSYN6Loopback needs raw sockets (run as root or in `unshare -Urn`
// with lo up); it skips otherwise.
func TestProbeSYN6Loopback(t *testing.T) {
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skip("no IPv6 loopback:", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	info := probeSYN6(context.Background(), net.IPv6loopback, port, time.Second)
	if info.WindowSize == 0 {
		t.Skip("raw IPv6 TCP socket unavailable or blocked")
	}
	if info.Tier != "raw" || info.Samples == 0 || info.TTL != 64 || info.IPID != "" || info.Options == "" {
		t.Errorf("unexpected fingerprint: %+v", info)
	}
	t.Logf("%+v", info)
}
