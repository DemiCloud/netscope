package scan

import (
	"encoding/binary"
	"net"
	"testing"
	"time"
)

// synAckPacket builds a minimal IPv4 SYN-ACK from src to a local port.
func synAckPacket(src net.IP, dstPort uint16, ttl uint8, df bool, id uint16, seq uint32, win uint16, opts []byte) []byte {
	pad := (4 - len(opts)%4) % 4
	opts = append(append([]byte{}, opts...), make([]byte, pad)...)
	pkt := make([]byte, 20+20+len(opts))
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	binary.BigEndian.PutUint16(pkt[4:6], id)
	if df {
		pkt[6] = 0x40
	}
	pkt[8], pkt[9] = ttl, 6
	copy(pkt[12:16], src.To4())
	copy(pkt[16:20], net.IPv4(192, 0, 2, 1).To4())
	tcp := pkt[20:]
	binary.BigEndian.PutUint16(tcp[0:2], 80)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	tcp[12] = byte((20+len(opts))/4) << 4
	tcp[13] = 0x12
	binary.BigEndian.PutUint16(tcp[14:16], win)
	copy(tcp[20:], opts)
	return pkt
}

func TestParseSYNReply(t *testing.T) {
	target := net.IPv4(192, 0, 2, 10)
	// MSS 1460, SACK, TS(1000,0), NOP, WScale 7
	opts := []byte{2, 4, 5, 0xB4, 4, 2, 8, 10, 0, 0, 3, 0xE8, 0, 0, 0, 0, 1, 3, 3, 7}
	pkt := synAckPacket(target, 50000, 57, true, 0, 12345, 28960, opts)
	r, ok := parseSYNReply(pkt, target, func(p uint16) bool { return p == 50000 })
	if !ok {
		t.Fatal("expected a SYN-ACK")
	}
	if r.ttl != 57 || !r.df || r.win != 28960 || r.seq != 12345 || !r.hasTS || r.tsval != 1000 {
		t.Errorf("bad parse: %+v", r)
	}
	if got := stackKinds(r.opts); got != "MSS SACK TS NOP WScale" {
		t.Errorf("kinds = %q", got)
	}
	if _, ok := parseSYNReply(pkt, target, func(uint16) bool { return false }); ok {
		t.Error("port filter ignored")
	}
	if _, ok := parseSYNReply(pkt, net.IPv4(192, 0, 2, 99), func(uint16) bool { return true }); ok {
		t.Error("source filter ignored")
	}
}

func TestClassifyIPID(t *testing.T) {
	cases := []struct {
		ids  []uint16
		want string
	}{
		{[]uint16{0, 0, 0, 0}, "zero"},
		{[]uint16{7, 7, 7}, "const"},
		{[]uint16{100, 101, 103, 104}, "incr"},
		{[]uint16{65534, 65535, 1}, "incr"}, // wraps
		{[]uint16{900, 41000, 12, 30000}, "random"},
		{[]uint16{5}, ""},
	}
	for _, tc := range cases {
		if got := classifyIPID(tc.ids); got != tc.want {
			t.Errorf("%v: got %q want %q", tc.ids, got, tc.want)
		}
	}
}

func TestClassifyISN(t *testing.T) {
	if got := classifyISN([]uint32{9, 9, 9}); got != "const" {
		t.Errorf("const: %q", got)
	}
	if got := classifyISN([]uint32{1000, 7000, 13000}); got != "incr" {
		t.Errorf("incr: %q", got)
	}
	if got := classifyISN([]uint32{0x91234567, 0x1a2b3c4d, 0xf0e0d0c0}); got != "random" {
		t.Errorf("random: %q", got)
	}
}

func TestTSRate(t *testing.T) {
	t0 := time.Now()
	rs := []synReply{
		{at: t0, hasTS: true, tsval: 1000},
		{at: t0.Add(500 * time.Millisecond), hasTS: true, tsval: 1500},
	}
	if hz := tsRate(rs); hz < 990 || hz > 1010 {
		t.Errorf("hz = %d, want ~1000", hz)
	}
	if tsRate(rs[:1]) != 0 {
		t.Error("single sample must be unknown")
	}
}

func TestInitialTTL(t *testing.T) {
	for in, want := range map[uint8]uint8{0: 0, 20: 32, 57: 64, 64: 64, 117: 128, 128: 128, 250: 255} {
		if got := initialTTL(in); got != want {
			t.Errorf("initialTTL(%d) = %d, want %d", in, got, want)
		}
	}
}

func TestStackVotes(t *testing.T) {
	cases := []struct {
		name string
		syn  SYNProbeInfo
		want OSHint
	}{
		{"linux", SYNProbeInfo{WindowSize: 64240, Options: "MSS(1460) SACK TS NOP WScale(7)", TTL: 57, IPID: "zero"}, OSLinux},
		{"linux no ts", SYNProbeInfo{WindowSize: 14600, Options: "MSS(1460) SACK NOP WScale(7)", TTL: 60}, OSLinux},
		{"windows", SYNProbeInfo{WindowSize: 65535, Options: "MSS(1460) NOP WScale(8) NOP NOP SACK", TTL: 120, IPID: "incr"}, OSWindows},
		{"macos", SYNProbeInfo{WindowSize: 65535, Options: "MSS(1460) NOP WScale(6) NOP NOP TS SACK", TTL: 60, IPID: "random"}, OSMacOS},
		{"tcpinfo windows", SYNProbeInfo{WindowSize: 65535, Tier: "tcpinfo", SACK: true, WScale: 8}, OSWindows},
		{"tcpinfo linux", SYNProbeInfo{WindowSize: 29200, Tier: "tcpinfo", SACK: true, TS: true, WScale: 7}, OSLinux},
		{"windows order on a 64-TTL path is weaker but still windows", SYNProbeInfo{WindowSize: 65535, Options: "MSS(1460) NOP WScale(8) NOP NOP SACK", TTL: 60}, OSWindows},
		{"nothing", SYNProbeInfo{}, OSUnknown},
	}
	for _, tc := range cases {
		got, _ := guessOS(0, BannerInfo{}, nil, nil, "", tc.syn)
		if got != tc.want {
			t.Errorf("%s: got %q want %q", tc.name, got, tc.want)
		}
	}
}

func TestStackVotesTTLContradiction(t *testing.T) {
	// Linux option order but a 128-initial TTL: do not claim Linux.
	got, _ := guessOS(0, BannerInfo{}, nil, nil, "", SYNProbeInfo{WindowSize: 1000, Options: "MSS(1460) SACK TS NOP WScale(7)", TTL: 120})
	if got == OSLinux {
		t.Errorf("contradictory TTL still voted Linux")
	}
}

func TestStackBeatsGenericSSH(t *testing.T) {
	got, _ := guessOS(0, BannerInfo{SSH: "SSH-2.0-OpenSSH_9.0"}, nil, nil, "",
		SYNProbeInfo{WindowSize: 65535, Options: "MSS(1460) NOP WScale(8) NOP NOP SACK", TTL: 125})
	if got != OSWindows {
		t.Errorf("stack should outweigh generic SSH, got %q", got)
	}
}

func TestAnalyzeReplies(t *testing.T) {
	t0 := time.Now()
	rs := make([]synReply, 4)
	for i := range rs {
		rs[i] = synReply{at: t0.Add(time.Duration(i) * 100 * time.Millisecond), ttl: 62, df: true, win: 29200,
			opts: "MSS(1460) SACK TS NOP WScale(7)", id: 0, seq: uint32(i) * 0x40000000, hasTS: true, tsval: 5000 + uint32(i)*100}
	}
	info := analyzeReplies(rs, "raw")
	if info.Tier != "raw" || info.Samples != 4 || info.IPID != "zero" || info.TTL != 62 || !info.DF {
		t.Errorf("unexpected: %+v", info)
	}
	if info.TSHz < 900 || info.TSHz > 1100 {
		t.Errorf("TSHz = %d", info.TSHz)
	}
	if analyzeReplies(nil, "raw") != (SYNProbeInfo{}) {
		t.Error("empty input must give zero info")
	}
}

func TestTCPInfoToProbe(t *testing.T) {
	info := tcpInfoToProbe(tcpiOptSACK|tcpiOptTimestamps|tcpiOptWScale, 1448, 65160, 7)
	if info.Tier != "tcpinfo" || !info.SACK || !info.TS || info.WScale != 7 || info.WindowSize != 65160 {
		t.Errorf("unexpected: %+v", info)
	}
	if got := tcpInfoToProbe(tcpiOptSACK, 1460, 8192, 0); got.WScale != -1 || got.TS {
		t.Errorf("no-wscale case: %+v", got)
	}
}
