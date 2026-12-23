package netinfo

import (
	"encoding/binary"
	"math/rand"
	"reflect"
	"testing"

	"golang.org/x/net/bpf"
)

func lldpTLV(typ int, v ...byte) []byte {
	h := uint16(typ<<9 | len(v))
	return append([]byte{byte(h >> 8), byte(h)}, v...)
}

func cat(parts ...[]byte) []byte {
	var o []byte
	for _, p := range parts {
		o = append(o, p...)
	}
	return o
}

var (
	macSrc     = []byte{0x02, 0x00, 0x5e, 0x10, 0x00, 0x01} // locally administered
	lldpDst    = []byte{0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e}
	lldpEnd    = lldpTLV(0)
	lldpChassi = lldpTLV(1, append([]byte{4}, 0x02, 0x00, 0x5e, 0x10, 0x00, 0x01)...)
	lldpPort   = lldpTLV(2, append([]byte{5}, []byte("Gi1/0/1")...)...)
	lldpTTL    = lldpTLV(3, 0x00, 0x78)
)

func lldpFrame(tlvs ...[]byte) []byte {
	return cat(lldpDst, macSrc, []byte{0x88, 0xcc}, cat(tlvs...))
}

func TestLLDPDecode(t *testing.T) {
	full := lldpFrame(lldpChassi, lldpPort, lldpTTL,
		lldpTLV(4, []byte("uplink")...),
		lldpTLV(5, []byte("sw1.example.com")...),
		lldpTLV(6, []byte("Example OS 1.0")...),
		lldpTLV(7, 0x00, 0x14, 0x00, 0x04), // Bridge + Router available
		lldpTLV(8, 5, 1, 192, 0, 2, 7, 2, 0, 0, 0, 1, 0),
		lldpEnd,
		[]byte{0xde, 0xad}) // trailing bytes after End are ignored

	tests := []struct {
		name  string
		frame []byte
		ok    bool
		want  L2DiscEvent
	}{
		{"all TLVs", full, true, L2DiscEvent{
			Protocol: "LLDP", SrcMAC: "02:00:5e:10:00:01", Device: "sw1.example.com",
			ChassisID: "02:00:5e:10:00:01", PortID: "Gi1/0/1", PortDesc: "uplink",
			Description: "Example OS 1.0", Capabilities: []string{"Bridge", "Router"},
			Addresses: []string{"192.0.2.7"}, TTL: 120}},
		{"device falls back to chassis", lldpFrame(lldpChassi, lldpPort, lldpTTL, lldpEnd), true, L2DiscEvent{
			Protocol: "LLDP", SrcMAC: "02:00:5e:10:00:01", Device: "02:00:5e:10:00:01",
			ChassisID: "02:00:5e:10:00:01", PortID: "Gi1/0/1", TTL: 120}},
		{"no end TLV", lldpFrame(lldpChassi, lldpPort, lldpTTL), true, L2DiscEvent{
			Protocol: "LLDP", SrcMAC: "02:00:5e:10:00:01", Device: "02:00:5e:10:00:01",
			ChassisID: "02:00:5e:10:00:01", PortID: "Gi1/0/1", TTL: 120}},
		{"ipv4 chassis, binary port", lldpFrame(lldpTLV(1, 5, 1, 198, 51, 100, 1), lldpTLV(2, 7, 0x01, 0xff), lldpTTL), true, L2DiscEvent{
			Protocol: "LLDP", SrcMAC: "02:00:5e:10:00:01", Device: "198.51.100.1",
			ChassisID: "198.51.100.1", PortID: "01:ff", TTL: 120}},
		{"control chars stripped", lldpFrame(lldpChassi, lldpPort, lldpTLV(5, 'a', 0x07, 'b', '\n'), lldpEnd), true, L2DiscEvent{
			Protocol: "LLDP", SrcMAC: "02:00:5e:10:00:01", Device: "ab",
			ChassisID: "02:00:5e:10:00:01", PortID: "Gi1/0/1"}},
		{"missing chassis", lldpFrame(lldpPort, lldpTTL, lldpEnd), false, L2DiscEvent{}},
		{"missing port", lldpFrame(lldpChassi, lldpTTL, lldpEnd), false, L2DiscEvent{}},
		{"TLV length overruns frame", lldpFrame(lldpChassi, []byte{0x04, 0xff, 'x'}), false, L2DiscEvent{}},
		{"bad TTL length", lldpFrame(lldpChassi, lldpPort, lldpTLV(3, 0x00), lldpEnd), false, L2DiscEvent{}},
		{"empty chassis TLV", lldpFrame(lldpTLV(1), lldpPort), false, L2DiscEvent{}},
		{"bad capabilities length", lldpFrame(lldpChassi, lldpPort, lldpTLV(7, 0, 1), lldpEnd), false, L2DiscEvent{}},
		{"single stray byte", lldpFrame(lldpChassi, lldpPort, []byte{0x00}), true, L2DiscEvent{
			Protocol: "LLDP", SrcMAC: "02:00:5e:10:00:01", Device: "02:00:5e:10:00:01",
			ChassisID: "02:00:5e:10:00:01", PortID: "Gi1/0/1"}},
		{"unicast destination", cat([]byte{0x02, 0, 0x5e, 0, 0, 9}, macSrc, []byte{0x88, 0xcc}, lldpChassi, lldpPort), false, L2DiscEvent{}},
		{"wrong ethertype", cat(lldpDst, macSrc, []byte{0x08, 0x00}, lldpChassi, lldpPort), false, L2DiscEvent{}},
		{"short frame", lldpDst, false, L2DiscEvent{}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := l2DiscFromEthernet(tc.frame)
			if ok != tc.ok {
				t.Fatalf("ok = %v, want %v (%+v)", ok, tc.ok, got)
			}
			if !ok {
				return
			}
			got.Time = tc.want.Time
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got  %+v\nwant %+v", got, tc.want)
			}
		})
	}
}

func cdpTLV(typ uint16, v ...byte) []byte {
	b := make([]byte, 4, 4+len(v))
	binary.BigEndian.PutUint16(b, typ)
	binary.BigEndian.PutUint16(b[2:], uint16(4+len(v)))
	return append(b, v...)
}

// cdpPDU assembles a CDP PDU with the checksum filled in.
func cdpPDU(version, ttl byte, tlvs ...[]byte) []byte {
	b := cat([]byte{version, ttl, 0, 0}, cat(tlvs...))
	binary.BigEndian.PutUint16(b[2:], cdpChecksum(b))
	return b
}

func cdpFrame(pdu []byte) []byte {
	payload := cat(cdpSNAP, pdu)
	hdr := cat([]byte{0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcc}, macSrc, []byte{byte(len(payload) >> 8), byte(len(payload))})
	return cat(hdr, payload, []byte{0, 0, 0, 0}) // Ethernet padding beyond the length field
}

func TestCDPDecode(t *testing.T) {
	addrs := cdpTLV(0x0002, 0, 0, 0, 2,
		1, 1, 0xcc, 0, 4, 192, 0, 2, 9,
		2, 8, 0xaa, 0xaa, 0x03, 0, 0, 0, 0x86, 0xdd, 0, 16, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1)
	good := cdpPDU(2, 180,
		cdpTLV(0x0001, []byte("sw2.example.com")...),
		addrs,
		cdpTLV(0x0003, []byte("GigabitEthernet0/1")...),
		cdpTLV(0x0004, 0, 0, 0, 0x09), // Router + Switch
		cdpTLV(0x0005, []byte("Example IOS 15.0")...),
		cdpTLV(0x0006, []byte("Example C9999")...),
		cdpTLV(0x1234, 1, 2, 3), // unknown TLV is skipped
	)
	want := L2DiscEvent{Protocol: "CDP", SrcMAC: "02:00:5e:10:00:01", Device: "sw2.example.com",
		PortID: "GigabitEthernet0/1", Platform: "Example C9999", Description: "Example IOS 15.0",
		Capabilities: []string{"Router", "Switch"}, Addresses: []string{"192.0.2.9", "2001:db8::1"}, TTL: 180}

	badSum := append([]byte(nil), good...)
	badSum[2] ^= 0xff
	oddLen := cdpPDU(2, 60, cdpTLV(0x0001, []byte("odd")...)) // 4+4+3 = 11 bytes: odd, checksum unchecked

	tests := []struct {
		name  string
		frame []byte
		ok    bool
		want  L2DiscEvent
	}{
		{"all TLVs", cdpFrame(good), true, want},
		{"odd length unchecked", cdpFrame(oddLen), true, L2DiscEvent{Protocol: "CDP", SrcMAC: "02:00:5e:10:00:01", Device: "odd", TTL: 60}},
		{"bad checksum", cdpFrame(badSum), false, L2DiscEvent{}},
		{"bad version", cdpFrame(cdpPDU(3, 10, cdpTLV(1, 'a', 'b'))), false, L2DiscEvent{}},
		{"no device id", cdpFrame(cdpPDU(2, 10, cdpTLV(3, 'a', 'b'))), false, L2DiscEvent{}},
		{"TLV shorter than header", cdpFrame(cdpPDU(2, 10, []byte{0, 1, 0, 2, 0, 0})), false, L2DiscEvent{}},
		{"TLV overruns PDU", cdpFrame(cdpPDU(2, 10, []byte{0, 1, 0xff, 0xff, 'a', 'b'})), false, L2DiscEvent{}},
		{"truncated header", cdpFrame([]byte{2, 10}), false, L2DiscEvent{}},
		{"wrong SNAP PID", func() []byte {
			f := cdpFrame(good)
			f[14+7] = 0x01
			return f
		}(), false, L2DiscEvent{}},
		{"length field beyond frame", func() []byte {
			f := cdpFrame(good)
			f[12], f[13] = 0x05, 0xdc
			return f
		}(), false, L2DiscEvent{}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := l2DiscFromEthernet(tc.frame)
			if ok != tc.ok {
				t.Fatalf("ok = %v, want %v (%+v)", ok, tc.ok, got)
			}
			if !ok {
				return
			}
			got.Time = tc.want.Time
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got  %+v\nwant %+v", got, tc.want)
			}
		})
	}
}

func TestCDPAddressesBounds(t *testing.T) {
	// A count larger than the data, and lengths that overrun, must not panic.
	for _, v := range [][]byte{
		nil, {0, 0, 0, 5}, {0, 0, 0, 1, 1}, {0, 0, 0, 1, 1, 255, 0xcc},
		{0, 0, 0, 1, 1, 1, 0xcc, 0xff, 0xff, 1}, {0xff, 0xff, 0xff, 0xff, 1, 1, 0xcc, 0, 4, 1, 2, 3, 4},
	} {
		_ = cdpAddresses(v)
	}
	if a := cdpAddresses([]byte{0xff, 0xff, 0xff, 0xff, 1, 1, 0xcc, 0, 4, 192, 0, 2, 1}); len(a) != 1 || a[0] != "192.0.2.1" {
		t.Errorf("addresses = %v", a)
	}
}

func TestL2DiscFilter(t *testing.T) {
	vm, err := bpf.NewVM(mustInstr(t, l2DiscFilter()))
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name  string
		frame []byte
		want  bool
	}{
		{"lldp", lldpFrame(lldpChassi, lldpPort), true},
		{"cdp", cdpFrame(cdpPDU(2, 1, cdpTLV(1, 'a'))), true},
		{"ipv4", cat(make([]byte, 12), []byte{0x08, 0x00}, make([]byte, 40)), false},
		{"other multicast", cat([]byte{0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcd}, macSrc, []byte{0, 8}, make([]byte, 20)), false},
		{"cisco prefix only", cat([]byte{0x01, 0x00, 0x0c, 0x00, 0x00, 0x00}, macSrc, []byte{0, 8}, make([]byte, 20)), false},
	}
	for _, tc := range tests {
		n, err := vm.Run(tc.frame)
		if err != nil {
			t.Fatal(err)
		}
		if (n > 0) != tc.want {
			t.Errorf("%s: accepted = %v, want %v", tc.name, n > 0, tc.want)
		}
	}
}

func mustInstr(t *testing.T, raw []bpf.RawInstruction) []bpf.Instruction {
	t.Helper()
	out, ok := bpf.Disassemble(raw)
	if !ok {
		t.Fatal("disassemble")
	}
	return out
}

// TestL2DiscFuzzSafe feeds mutated and random frames through the decoder; it
// must never panic.
func TestL2DiscFuzzSafe(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	seeds := [][]byte{
		lldpFrame(lldpChassi, lldpPort, lldpTTL, lldpTLV(8, 5, 1, 192, 0, 2, 7, 2, 0, 0, 0, 1, 0), lldpEnd),
		cdpFrame(cdpPDU(2, 180, cdpTLV(1, 'a'), cdpTLV(2, 0, 0, 0, 1, 1, 1, 0xcc, 0, 4, 1, 2, 3, 4))),
	}
	for i := 0; i < 20000; i++ {
		f := append([]byte(nil), seeds[i%len(seeds)]...)
		switch r.Intn(3) {
		case 0:
			f = f[:r.Intn(len(f)+1)]
		case 1:
			for j := 0; j < 1+r.Intn(4); j++ {
				f[r.Intn(len(f))] = byte(r.Intn(256))
			}
		default:
			f = make([]byte, r.Intn(80))
			r.Read(f)
			if len(f) >= 6 && r.Intn(2) == 0 {
				copy(f, cdpMulticast)
			}
		}
		l2DiscFromEthernet(f)
	}
}
