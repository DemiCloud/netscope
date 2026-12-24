package netinfo

import (
	"encoding/binary"
	"math/rand"
	"net"
	"reflect"
	"testing"
	"time"

	"golang.org/x/net/bpf"
	"golang.org/x/net/dns/dnsmessage"
)

var (
	macA = []byte{0x02, 0x00, 0x5e, 0x10, 0x00, 0x0a} // locally administered
	macB = []byte{0x02, 0x00, 0x5e, 0x10, 0x00, 0x0b}
	// Solicited-node and all-nodes multicast MACs.
	macSolicited = []byte{0x33, 0x33, 0xff, 0x00, 0x00, 0x01}
	macAllNodes  = []byte{0x33, 0x33, 0x00, 0x00, 0x00, 0x01}
	macMDNS      = []byte{0x33, 0x33, 0x00, 0x00, 0x00, 0xfb}
)

// onesSum is an independent RFC 1071 implementation used to build test
// frames (the code under test uses its own).
func onesSum(parts ...[]byte) uint16 {
	var sum uint32
	var odd []byte
	for _, b := range parts {
		if len(odd) > 0 {
			b = append(append([]byte{}, odd...), b...)
			odd = nil
		}
		if len(b)%2 == 1 {
			odd = b[len(b)-1:]
			b = b[:len(b)-1]
		}
		for i := 0; i < len(b); i += 2 {
			sum += uint32(binary.BigEndian.Uint16(b[i:]))
		}
	}
	if len(odd) > 0 {
		sum += uint32(odd[0]) << 8
	}
	for sum > 0xffff {
		sum = sum&0xffff + sum>>16
	}
	return uint16(sum)
}

// v6Frame wraps an upper-layer message (checksum field at csumOff, zeroed)
// in IPv6 and Ethernet, filling in the checksum.
func v6Frame(dstMAC, srcMAC []byte, src, dst string, proto, hop byte, csumOff int, msg []byte) []byte {
	s, d := net.ParseIP(src).To16(), net.ParseIP(dst).To16()
	pseudo := cat(s, d, []byte{0, 0, byte(len(msg) >> 8), byte(len(msg)), 0, 0, 0, proto})
	c := ^onesSum(pseudo, msg)
	msg = append([]byte{}, msg...)
	binary.BigEndian.PutUint16(msg[csumOff:], c)
	ip := cat([]byte{0x60, 0, 0, 0, byte(len(msg) >> 8), byte(len(msg)), proto, hop}, s, d)
	return cat(dstMAC, srcMAC, []byte{0x86, 0xdd}, ip, msg)
}

func icmpFrame(dstMAC, srcMAC []byte, src, dst string, hop byte, msg []byte) []byte {
	return v6Frame(dstMAC, srcMAC, src, dst, ipProtoICMPv6, hop, 2, msg)
}

func lla(typ byte, mac []byte) []byte { return cat([]byte{typ, 1}, mac) }

func nsMsg(target string, opts ...[]byte) []byte {
	return cat([]byte{135, 0, 0, 0, 0, 0, 0, 0}, net.ParseIP(target).To16(), cat(opts...))
}

func naMsg(flags byte, target string, opts ...[]byte) []byte {
	return cat([]byte{136, 0, 0, 0, flags, 0, 0, 0}, net.ParseIP(target).To16(), cat(opts...))
}

func TestNDPDecode(t *testing.T) {
	tests := []struct {
		name  string
		frame []byte
		ok    bool
		want  NDPEvent
	}{
		{
			name:  "NS with source link-layer option",
			frame: icmpFrame(macSolicited, macA, "fe80::a", "ff02::1:ff00:1", 255, nsMsg("2001:db8::1", lla(1, macA))),
			ok:    true,
			want: NDPEvent{Kind: "NS", SrcMAC: "02:00:5e:10:00:0a", SrcIP: "fe80::a", DstIP: "ff02::1:ff00:1",
				Target: "2001:db8::1", Link: "02:00:5e:10:00:0a"},
		},
		{
			name:  "NS duplicate address detection has no option",
			frame: icmpFrame(macSolicited, macA, "::", "ff02::1:ff00:1", 255, nsMsg("fe80::a")),
			ok:    true,
			want:  NDPEvent{Kind: "NS", SrcMAC: "02:00:5e:10:00:0a", SrcIP: "::", DstIP: "ff02::1:ff00:1", Target: "fe80::a"},
		},
		{
			name:  "NS from unspecified source drops a source option",
			frame: icmpFrame(macSolicited, macA, "::", "ff02::1:ff00:1", 255, nsMsg("fe80::a", lla(1, macB))),
			ok:    true,
			want:  NDPEvent{Kind: "NS", SrcMAC: "02:00:5e:10:00:0a", SrcIP: "::", DstIP: "ff02::1:ff00:1", Target: "fe80::a"},
		},
		{
			name:  "NA router solicited override with target option",
			frame: icmpFrame(macB, macA, "fe80::a", "fe80::b", 255, naMsg(0xe0, "fe80::a", lla(2, macA))),
			ok:    true,
			want: NDPEvent{Kind: "NA", SrcMAC: "02:00:5e:10:00:0a", SrcIP: "fe80::a", DstIP: "fe80::b",
				Target: "fe80::a", Link: "02:00:5e:10:00:0a", Router: true, Solic: true, Over: true},
		},
		{
			name:  "unsolicited NA to all-nodes without option",
			frame: icmpFrame(macAllNodes, macA, "fe80::a", "ff02::1", 255, naMsg(0x20, "fe80::a")),
			ok:    true,
			want:  NDPEvent{Kind: "NA", SrcMAC: "02:00:5e:10:00:0a", SrcIP: "fe80::a", DstIP: "ff02::1", Target: "fe80::a", Over: true},
		},
		{
			name:  "NA ignores a source link-layer option and unknown options",
			frame: icmpFrame(macB, macA, "fe80::a", "fe80::b", 255, naMsg(0x40, "fe80::a", lla(1, macB), cat([]byte{5, 1}, make([]byte, 6)), lla(2, macA))),
			ok:    true,
			want: NDPEvent{Kind: "NA", SrcMAC: "02:00:5e:10:00:0a", SrcIP: "fe80::a", DstIP: "fe80::b",
				Target: "fe80::a", Link: "02:00:5e:10:00:0a", Solic: true},
		},
		{
			name:  "vlan tagged",
			frame: vlanTag(icmpFrame(macSolicited, macA, "fe80::a", "ff02::1:ff00:1", 255, nsMsg("fe80::b", lla(1, macA)))),
			ok:    true,
			want: NDPEvent{Kind: "NS", SrcMAC: "02:00:5e:10:00:0a", SrcIP: "fe80::a", DstIP: "ff02::1:ff00:1",
				Target: "fe80::b", Link: "02:00:5e:10:00:0a"},
		},
		{name: "routed hop limit", frame: icmpFrame(macB, macA, "fe80::a", "fe80::b", 254, naMsg(0x20, "fe80::a"))},
		{name: "NA S flag to multicast", frame: icmpFrame(macAllNodes, macA, "fe80::a", "ff02::1", 255, naMsg(0x60, "fe80::a"))},
		{name: "multicast target", frame: icmpFrame(macB, macA, "fe80::a", "fe80::b", 255, naMsg(0x20, "ff02::1"))},
		{name: "NS from :: to unicast", frame: icmpFrame(macB, macA, "::", "fe80::b", 255, nsMsg("fe80::a"))},
		{name: "non-zero code", frame: icmpFrame(macB, macA, "fe80::a", "fe80::b", 255, cat([]byte{136, 1, 0, 0, 0x20, 0, 0, 0}, net.ParseIP("fe80::a").To16()))},
		{name: "zero-length option", frame: icmpFrame(macB, macA, "fe80::a", "fe80::b", 255, naMsg(0x20, "fe80::a", []byte{2, 0, 0, 0, 0, 0, 0, 0}))},
		{name: "option overruns message", frame: icmpFrame(macB, macA, "fe80::a", "fe80::b", 255, naMsg(0x20, "fe80::a", []byte{2, 2, 1, 2, 3, 4, 5, 6}))},
		{name: "message shorter than header", frame: icmpFrame(macB, macA, "fe80::a", "fe80::b", 255, naMsg(0x20, "fe80::a")[:20])},
		{name: "other ICMPv6 type", frame: icmpFrame(macB, macA, "fe80::a", "fe80::b", 255, cat([]byte{128, 0, 0, 0, 0, 0, 0, 0}, make([]byte, 16)))},
		{name: "bad checksum", frame: corrupt(icmpFrame(macB, macA, "fe80::a", "fe80::b", 255, naMsg(0x20, "fe80::a")), 14+40+3)},
		{name: "IPv4 ethertype", frame: cat(macB, macA, []byte{0x08, 0x00}, make([]byte, 60))},
		{name: "runt", frame: macA},
		{name: "payload length beyond frame", frame: lengthLie(icmpFrame(macB, macA, "fe80::a", "fe80::b", 255, naMsg(0x20, "fe80::a")))},
	}
	for _, tc := range tests {
		got, ok := ndpFromEthernet(tc.frame)
		if ok != tc.ok {
			t.Errorf("%s: ok = %v, want %v (%+v)", tc.name, ok, tc.ok, got)
			continue
		}
		if ok && !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s:\n got %+v\nwant %+v", tc.name, got, tc.want)
		}
	}
}

func vlanTag(f []byte) []byte {
	return cat(f[:12], []byte{0x81, 0x00, 0x00, 0x05}, f[12:])
}

func corrupt(f []byte, i int) []byte {
	f = append([]byte{}, f...)
	f[i] ^= 0xff
	return f
}

func lengthLie(f []byte) []byte {
	f = append([]byte{}, f...)
	binary.BigEndian.PutUint16(f[14+4:], 500)
	return f
}

// ethernet padding after the IPv6 payload must be ignored.
func TestNDPIgnoresTrailingPadding(t *testing.T) {
	f := cat(icmpFrame(macB, macA, "fe80::a", "fe80::b", 255, naMsg(0x20, "fe80::a", lla(2, macA))), make([]byte, 6))
	if ev, ok := ndpFromEthernet(f); !ok || ev.Link != "02:00:5e:10:00:0a" {
		t.Fatalf("padded frame: %+v %v", ev, ok)
	}
}

func mdnsMsg(t *testing.T, response bool, rrs ...dnsmessage.Resource) []byte {
	t.Helper()
	m := dnsmessage.Message{Header: dnsmessage.Header{Response: response}, Answers: rrs}
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func aaaa(name, ip string) dnsmessage.Resource {
	var a [16]byte
	copy(a[:], net.ParseIP(ip).To16())
	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET},
		Body:   &dnsmessage.AAAAResource{AAAA: a},
	}
}

func aRec(name, ip string) dnsmessage.Resource {
	var a [4]byte
	copy(a[:], net.ParseIP(ip).To4())
	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET},
		Body:   &dnsmessage.AResource{A: a},
	}
}

func txt(name string) dnsmessage.Resource {
	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET},
		Body:   &dnsmessage.TXTResource{TXT: []string{"k=v"}},
	}
}

func udpMDNS(dport uint16, src, dst string, hop byte, dns []byte) []byte {
	udp := cat([]byte{0x14, 0xe9, byte(dport >> 8), byte(dport), 0, 0, 0, 0}, dns)
	binary.BigEndian.PutUint16(udp[4:], uint16(len(udp)))
	return v6Frame(macMDNS, macA, src, dst, ipProtoUDP, hop, 6, udp)
}

func TestMDNSv6Decode(t *testing.T) {
	resp := mdnsMsg(t, true, txt("svc._http._tcp.local."), aaaa("Host.local.", "2001:db8::a"), aRec("host.local.", "192.0.2.10"))
	ev, ok := ndpFromEthernet(udpMDNS(5353, "fe80::a", "ff02::fb", 255, resp))
	if !ok {
		t.Fatal("response rejected")
	}
	want := []MDNSAddr{{"host.local.", "2001:db8::a"}, {"host.local.", "192.0.2.10"}}
	if ev.Kind != "mDNS" || ev.SrcIP != "fe80::a" || !reflect.DeepEqual(ev.Names, want) {
		t.Fatalf("got %+v", ev)
	}
	for name, f := range map[string][]byte{
		"query":          udpMDNS(5353, "fe80::a", "ff02::fb", 255, mdnsMsg(t, false, aaaa("h.local.", "fe80::a"))),
		"wrong port":     udpMDNS(5354, "fe80::a", "ff02::fb", 255, resp),
		"wrong group":    udpMDNS(5353, "fe80::a", "ff02::1", 255, resp),
		"routed":         udpMDNS(5353, "fe80::a", "ff02::fb", 64, resp),
		"no addresses":   udpMDNS(5353, "fe80::a", "ff02::fb", 255, mdnsMsg(t, true, txt("x.local."))),
		"garbage dns":    udpMDNS(5353, "fe80::a", "ff02::fb", 255, []byte{1, 2, 3}),
		"truncated dns":  udpMDNS(5353, "fe80::a", "ff02::fb", 255, resp[:len(resp)-3]),
		"bad udp length": lengthLie(udpMDNS(5353, "fe80::a", "ff02::fb", 255, resp)),
	} {
		if ev, ok := ndpFromEthernet(f); ok {
			t.Errorf("%s accepted: %+v", name, ev)
		}
	}
}

// Mutated and truncated frames must never panic the decoder.
func TestNDPMutationSafe(t *testing.T) {
	resp := mdnsMsg(t, true, aaaa("host.local.", "2001:db8::a"), aRec("host.local.", "192.0.2.10"))
	seeds := [][]byte{
		icmpFrame(macSolicited, macA, "fe80::a", "ff02::1:ff00:1", 255, nsMsg("2001:db8::1", lla(1, macA))),
		icmpFrame(macB, macA, "fe80::a", "fe80::b", 255, naMsg(0xe0, "fe80::a", lla(2, macA))),
		udpMDNS(5353, "fe80::a", "ff02::fb", 255, resp),
	}
	rng := rand.New(rand.NewSource(1))
	for _, s := range seeds {
		for n := 0; n <= len(s); n++ {
			ndpFromEthernet(s[:n])
		}
		for i := 0; i < 5000; i++ {
			f := append([]byte{}, s...)
			for k := rng.Intn(4) + 1; k > 0; k-- {
				f[rng.Intn(len(f))] = byte(rng.Intn(256))
			}
			ndpFromEthernet(f)
			ndpFromEthernet(f[:rng.Intn(len(f)+1)])
		}
	}
}

func TestNDPFilter(t *testing.T) {
	vm, err := bpf.NewVM(mustDisassemble(t, ndpFilter()))
	if err != nil {
		t.Fatal(err)
	}
	resp := mdnsMsg(t, true, aaaa("host.local.", "2001:db8::a"))
	cases := []struct {
		name string
		f    []byte
		want bool
	}{
		{"NS", icmpFrame(macSolicited, macA, "fe80::a", "ff02::1:ff00:1", 255, nsMsg("fe80::b")), true},
		{"NA", icmpFrame(macB, macA, "fe80::a", "fe80::b", 255, naMsg(0x20, "fe80::a")), true},
		{"echo", icmpFrame(macB, macA, "fe80::a", "fe80::b", 255, cat([]byte{128, 0, 0, 0}, make([]byte, 20))), false},
		{"mdns", udpMDNS(5353, "fe80::a", "ff02::fb", 255, resp), true},
		{"other udp", udpMDNS(5000, "fe80::a", "ff02::fb", 255, resp), false},
		{"vlan NS", vlanTag(icmpFrame(macSolicited, macA, "fe80::a", "ff02::1:ff00:1", 255, nsMsg("fe80::b"))), true},
		{"vlan mdns", vlanTag(udpMDNS(5353, "fe80::a", "ff02::fb", 255, resp)), true},
		{"vlan echo", vlanTag(icmpFrame(macB, macA, "fe80::a", "fe80::b", 255, cat([]byte{128, 0, 0, 0}, make([]byte, 20)))), false},
		{"vlan other udp", vlanTag(udpMDNS(5000, "fe80::a", "ff02::fb", 255, resp)), false},
		{"vlan ipv4", vlanTag(cat(macB, macA, []byte{0x08, 0x00}, make([]byte, 60))), false},
		{"ipv4", cat(macB, macA, []byte{0x08, 0x00}, make([]byte, 60)), false},
		{"tcp", v6Frame(macB, macA, "fe80::a", "fe80::b", 6, 255, 16, make([]byte, 24)), false},
	}
	for _, c := range cases {
		n, err := vm.Run(c.f)
		if err != nil {
			t.Fatal(err)
		}
		if (n > 0) != c.want {
			t.Errorf("%s: accepted=%v, want %v", c.name, n > 0, c.want)
		}
	}
}

func mustDisassemble(t *testing.T, raw []bpf.RawInstruction) []bpf.Instruction {
	t.Helper()
	ins, ok := bpf.Disassemble(raw)
	if !ok {
		t.Fatal("filter does not disassemble")
	}
	return ins
}

func TestV6Scope(t *testing.T) {
	for ip, want := range map[string]string{
		"fe80::1": ScopeLinkLocal, "febf::1": ScopeLinkLocal, "fec0::1": ScopeOther,
		"fd00::1": ScopeULA, "fc00::1": ScopeULA, "2001:db8::1": ScopeGlobal, "3fff::1": ScopeGlobal,
		"ff02::1": "", "::": "", "::1": "", "192.0.2.1": "", "::ffff:192.0.2.1": "", "4000::1": ScopeOther,
	} {
		if got := V6Scope(net.ParseIP(ip)); got != want {
			t.Errorf("V6Scope(%s) = %q, want %q", ip, got, want)
		}
	}
}

func TestV6TableCorrelation(t *testing.T) {
	now := time.Unix(1700000000, 0)
	tb := NewV6Table()
	const ma, mb = "02:00:5e:10:00:0a", "02:00:5e:10:00:0b"
	// A answers a solicitation for its ULA address, then announces its
	// link-local address and a global one via NS.
	tb.Observe(NDPEvent{Kind: "NA", SrcMAC: ma, SrcIP: "fd00::a", Target: "fd00::a", Link: ma}, now)
	tb.Observe(NDPEvent{Kind: "NS", SrcMAC: ma, SrcIP: "fe80::a", Target: "fd00::b", Link: ma}, now)
	tb.Observe(NDPEvent{Kind: "NS", SrcMAC: ma, SrcIP: "2001:db8::a", Target: "fe80::b"}, now) // no option: frame MAC
	// B, a different host.
	tb.Observe(NDPEvent{Kind: "NA", SrcMAC: mb, SrcIP: "fe80::b", Target: "fe80::b"}, now)
	// DAD and multicast sources carry no binding.
	tb.Observe(NDPEvent{Kind: "NS", SrcMAC: mb, SrcIP: "::", Target: "fe80::c"}, now)
	tb.Observe(NDPEvent{Kind: "NS", SrcMAC: "33:33:00:00:00:01", SrcIP: "fe80::d", Target: "fe80::c"}, now) // multicast MAC

	var got []string
	for _, a := range tb.AddrsForMAC(ma) {
		got = append(got, a.Scope+" "+a.IP)
	}
	want := []string{"link-local fe80::a", "ula fd00::a", "global 2001:db8::a"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("host A addrs = %v, want %v", got, want)
	}
	if b := tb.AddrsForMAC(mb); len(b) != 1 || b[0].IP != "fe80::b" {
		t.Fatalf("host B addrs = %+v", b)
	}
	if tb.MACFor("2001:db8::a") != ma || tb.MACFor("fe80::c") != "" || tb.MACFor("fe80::d") != "" {
		t.Fatal("MACFor wrong")
	}
	if n := len(tb.Entries()); n != 4 {
		t.Fatalf("entries = %d, want 4", n)
	}
	// An address that moves to another MAC is re-bound.
	tb.Observe(NDPEvent{Kind: "NA", SrcMAC: mb, SrcIP: "fd00::a", Target: "fd00::a", Link: mb}, now.Add(time.Second))
	if tb.MACFor("fd00::a") != mb || len(tb.AddrsForMAC(ma)) != 2 {
		t.Fatal("rebind failed")
	}
}

func TestV6TableMDNS(t *testing.T) {
	now := time.Unix(1700000000, 0)
	tb := NewV6Table()
	const ma = "02:00:5e:10:00:0a"
	tb.Observe(NDPEvent{Kind: "mDNS", SrcMAC: ma, SrcIP: "fe80::a", Names: []MDNSAddr{
		{"host.local.", "fe80::a"}, {"host.local.", "2001:db8::a"}, {"host.local.", "192.0.2.10"},
		{"printer.local.", "2001:db8::99"}, // answered on behalf of another host: not attributed
	}}, now)
	if got := tb.IPv4ForMAC(ma); !reflect.DeepEqual(got, []string{"192.0.2.10"}) {
		t.Fatalf("IPv4ForMAC = %v", got)
	}
	if tb.MACFor("192.0.2.10") != ma || tb.MACFor("2001:db8::a") != ma {
		t.Fatal("own-name records not attributed")
	}
	if tb.MACFor("2001:db8::99") != "" {
		t.Fatal("proxied record attributed to the sender")
	}
	if n := len(tb.AddrsForMAC(ma)); n != 2 {
		t.Fatalf("v6 addrs = %d, want 2", n)
	}
}

func TestV6TableBounded(t *testing.T) {
	tb := NewV6Table()
	for i := 0; i < maxV6TableCells+50; i++ {
		ip := net.IP{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, byte(i >> 16), byte(i >> 8), byte(i)}
		tb.Observe(NDPEvent{Kind: "NS", SrcMAC: "02:00:5e:10:00:0a", SrcIP: ip.String()}, time.Now())
	}
	if len(tb.cells) != maxV6TableCells {
		t.Fatalf("cells = %d", len(tb.cells))
	}
}
