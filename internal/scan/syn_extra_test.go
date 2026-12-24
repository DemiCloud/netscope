package scan

import (
	"net"
	"strings"
	"testing"
)

var (
	xSrc = net.ParseIP("192.0.2.1")
	xDst = net.ParseIP("192.0.2.2")
)

func TestBuildTCPPacketChecksums(t *testing.T) {
	p := tcpProbe{srcPort: 40000, dstPort: 80, seq: 7, flags: tcpSYN | tcpECE | tcpCWR, win: 1024, opts: []byte{2, 4, 5, 0xb4}, df: true}
	pkt := buildTCPPacket(xSrc, xDst, p, 99)
	if len(pkt) != 44 || pkt[6]&0x40 == 0 {
		t.Fatalf("len=%d flags=%x", len(pkt), pkt[6])
	}
	if internetChecksum(pkt[:20]) != 0 {
		t.Error("bad IP checksum")
	}
	if tcpChecksum(xSrc.To4(), xDst.To4(), pkt[20:]) != 0 {
		t.Error("bad TCP checksum")
	}
	r, ok := parseTCPReply(pkt, xSrc, func(port uint16) bool { return port == 80 })
	if !ok || r.flags != tcpSYN|tcpECE|tcpCWR || r.win != 1024 || r.srcPort != 40000 {
		t.Fatalf("round trip: %+v ok=%v", r, ok)
	}
	if _, ok := parseTCPReply(pkt, xDst, func(uint16) bool { return true }); ok {
		t.Error("accepted wrong source")
	}
	if _, ok := parseTCPReply(pkt, xSrc, func(uint16) bool { return false }); ok {
		t.Error("ignored port filter")
	}
}

func TestBuildEchoPacket(t *testing.T) {
	pkt := buildEchoPacket(xSrc, xDst, 0x1234, 1, true, 0, 9, 120)
	if len(pkt) != 148 || pkt[6]&0x40 == 0 || pkt[20+1] != 9 {
		t.Fatalf("unexpected packet len=%d", len(pkt))
	}
	if internetChecksum(pkt[:20]) != 0 || internetChecksum(pkt[20:]) != 0 {
		t.Error("bad checksum")
	}
	// An echo reply from the target carries the same id.
	rep := buildEchoPacket(xDst, xSrc, 0x1234, 1, false, 0, 0, 8)
	rep[20] = 0
	if r, ok := parseEchoReply(rep, xDst, 0x1234); !ok || r.seq != 1 || r.df {
		t.Errorf("reply: %+v ok=%v", r, ok)
	}
	if _, ok := parseEchoReply(rep, xDst, 1); ok {
		t.Error("accepted wrong id")
	}
}

func TestFlagsAndRelations(t *testing.T) {
	if got := flagString(tcpSYN | tcpACK | tcpECE); got != "EAS" {
		t.Errorf("flagString = %q", got)
	}
	if ackRel(0, 5) != "Z" || ackRel(5, 5) != "S" || ackRel(6, 5) != "S+" || ackRel(9, 5) != "O" {
		t.Error("ackRel")
	}
	if seqRel(0, 5) != "Z" || seqRel(5, 5) != "A" || seqRel(6, 5) != "A+" || seqRel(9, 5) != "O" {
		t.Error("seqRel")
	}
	if q := quirks(tcpReply{rsvd: true, urg: 1}); q != "RU" {
		t.Errorf("quirks = %q", q)
	}
	if q := quirks(tcpReply{urg: 1, flags: tcpURG}); q != "" {
		t.Errorf("quirks with URG = %q", q)
	}
}

func TestSummarizeClosed(t *testing.T) {
	if got := summarizeClosed("T5", nil, ""); got != "T5[R=N]" {
		t.Errorf("no reply: %q", got)
	}
	got := summarizeClosed("T5", &tcpReply{ttl: 60, win: 0, flags: tcpRST | tcpACK}, "A=S+")
	for _, want := range []string{"T5[R=Y", "DF=N", "TG=64", "W=0", "F=AR", "A=S+"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q lacks %q", got, want)
		}
	}
}

func TestSummarizeECN(t *testing.T) {
	cases := []struct {
		f    byte
		want string
	}{
		{tcpSYN | tcpACK | tcpECE, "CC=Y"},
		{tcpSYN | tcpACK, "CC=N"},
		{tcpSYN | tcpACK | tcpECE | tcpCWR, "CC=S"},
		{tcpSYN | tcpACK | tcpCWR, "CC=O"},
	}
	for _, c := range cases {
		if got := summarizeECN(&tcpReply{flags: c.f}); got != c.want {
			t.Errorf("flags %x: %q, want %q", c.f, got, c.want)
		}
	}
	if summarizeECN(nil) != "" || summarizeECN(&tcpReply{flags: tcpRST}) != "" {
		t.Error("non SYN-ACK should summarize empty")
	}
}

func TestSummarizeEcho(t *testing.T) {
	if summarizeEcho(nil, nil) != "" {
		t.Error("no replies")
	}
	got := summarizeEcho(&echoReply{ttl: 60, df: true, code: 9}, &echoReply{ttl: 60})
	if got != "TG=64 DFI=S CD=S" {
		t.Errorf("got %q", got)
	}
	if got := summarizeEcho(&echoReply{ttl: 120}, &echoReply{ttl: 120}); got != "TG=128 DFI=N CD=Z" {
		t.Errorf("got %q", got)
	}
}
