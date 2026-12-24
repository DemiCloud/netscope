package netinfo

import (
	"encoding/binary"
	"testing"

	"golang.org/x/net/bpf"
)

// dhcpTestFrame builds Ethernet+IPv4+UDP+BOOTP/DHCP for 192.0.2.0/24 with the
// given UDP ports, DHCP message type and client MAC 02:00:00:00:00:01.
func dhcpTestFrame(srcPort, dstPort uint16, msgType byte, ipFlagsFrag uint16, proto byte) []byte {
	return dhcpTestFrameOpts(srcPort, dstPort, msgType, ipFlagsFrag, proto, nil)
}

// dhcpTestFrameOpts is dhcpTestFrame with extra raw options before END.
func dhcpTestFrameOpts(srcPort, dstPort uint16, msgType byte, ipFlagsFrag uint16, proto byte, extra []byte) []byte {
	bootp := make([]byte, 240)
	bootp[0] = 1
	bootp[1] = 1
	bootp[2] = 6
	binary.BigEndian.PutUint32(bootp[4:], 0xdeadbeef)
	copy(bootp[16:20], []byte{192, 0, 2, 50}) // yiaddr
	copy(bootp[28:34], []byte{2, 0, 0, 0, 0, 1})
	binary.BigEndian.PutUint32(bootp[236:], dhcpMagic)
	opts := []byte{53, 1, msgType, 54, 4, 192, 0, 2, 1, 12, 4, 'h', 'o', 's', 't'}
	opts = append(append(opts, extra...), 255)
	bootp = append(bootp, opts...)

	udp := make([]byte, 8)
	binary.BigEndian.PutUint16(udp[0:], srcPort)
	binary.BigEndian.PutUint16(udp[2:], dstPort)
	binary.BigEndian.PutUint16(udp[4:], uint16(8+len(bootp)))
	udp = append(udp, bootp...)

	ip := make([]byte, 20)
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:], uint16(20+len(udp)))
	binary.BigEndian.PutUint16(ip[6:], ipFlagsFrag)
	ip[8] = 64
	ip[9] = proto
	copy(ip[12:16], []byte{192, 0, 2, 1})
	copy(ip[16:20], []byte{255, 255, 255, 255})
	ip = append(ip, udp...)

	eth := make([]byte, 14)
	for i := 0; i < 6; i++ {
		eth[i] = 0xff
	}
	eth[6] = 2
	binary.BigEndian.PutUint16(eth[12:], etherTypeIPv4)
	return append(eth, ip...)
}

func TestDHCPFromEthernet(t *testing.T) {
	f := dhcpTestFrame(67, 68, byte(DHCPOffer), 0, 17)
	ev, ok := dhcpFromEthernet(f)
	if !ok {
		t.Fatal("frame not parsed")
	}
	if ev.Type != DHCPOffer || ev.XID != 0xdeadbeef || ev.ClientMAC != "02:00:00:00:00:01" ||
		ev.OfferedIP != "192.0.2.50" || ev.ServerIP != "192.0.2.1" || ev.Hostname != "host" {
		t.Fatalf("unexpected event: %+v", ev)
	}
	if ev.ClientIP != "" {
		t.Fatalf("ClientIP = %q, want empty", ev.ClientIP)
	}
}

func TestDHCPFromEthernetVLAN(t *testing.T) {
	f := dhcpTestFrame(68, 67, byte(DHCPDiscover), 0, 17)
	tagged := append([]byte{}, f[:12]...)
	tagged = append(tagged, 0x81, 0x00, 0x00, 0x05, 0x08, 0x00)
	tagged = append(tagged, f[14:]...)
	ev, ok := dhcpFromEthernet(tagged)
	if !ok || ev.Type != DHCPDiscover {
		t.Fatalf("tagged frame: ok=%v ev=%+v", ok, ev)
	}
}

func TestDHCPFromEthernetRejects(t *testing.T) {
	if _, ok := dhcpFromEthernet(nil); ok {
		t.Error("nil frame accepted")
	}
	if _, ok := dhcpFromEthernet(dhcpTestFrame(1000, 2000, 1, 0, 17)); ok {
		t.Error("non-DHCP ports accepted")
	}
	f := dhcpTestFrame(67, 68, 2, 0, 17)
	binary.BigEndian.PutUint16(f[12:], 0x86dd)
	if _, ok := dhcpFromEthernet(f); ok {
		t.Error("non-IPv4 accepted")
	}
}

func TestDHCPFilter(t *testing.T) {
	vm, err := bpf.NewVM(rawToInsns(t, dhcpFilter()))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name  string
		frame []byte
		want  bool
	}{
		{"server to client", dhcpTestFrame(67, 68, 2, 0, 17), true},
		{"client to server", dhcpTestFrame(68, 67, 1, 0, 17), true},
		{"relay 67 to 67", dhcpTestFrame(67, 67, 1, 0, 17), true},
		{"other ports", dhcpTestFrame(5000, 6000, 1, 0, 17), false},
		{"tcp", dhcpTestFrame(67, 68, 1, 0, 6), false},
		{"fragment", dhcpTestFrame(67, 68, 1, 0x00b9, 17), false},
		{"src port only 68", dhcpTestFrame(68, 9999, 1, 0, 17), true},
		{"dst port only 67", dhcpTestFrame(9999, 67, 1, 0, 17), true},
	}
	for _, c := range cases {
		n, err := vm.Run(c.frame)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if (n > 0) != c.want {
			t.Errorf("%s: accepted=%v, want %v", c.name, n > 0, c.want)
		}
	}
	arp := make([]byte, 60)
	binary.BigEndian.PutUint16(arp[12:], 0x0806)
	if n, _ := vm.Run(arp); n != 0 {
		t.Error("ARP frame accepted")
	}
}

func rawToInsns(t *testing.T, raw []bpf.RawInstruction) []bpf.Instruction {
	t.Helper()
	out, ok := bpf.Disassemble(raw)
	if !ok {
		t.Fatal("filter does not disassemble")
	}
	return out
}

func TestBPFRecords(t *testing.T) {
	// struct bpf_hdr is 26 bytes on LP64 (timeval 16, caplen, datalen,
	// hdrlen u16); the kernel sets hdrlen so the frame lands at offset 26 for
	// Ethernet, and pads each record to 8 bytes.
	rec := func(frame []byte, hdrlen int) []byte {
		b := make([]byte, 0, 64)
		h := make([]byte, 16+10)
		binary.NativeEndian.PutUint32(h[16:], uint32(len(frame)))
		binary.NativeEndian.PutUint32(h[20:], uint32(len(frame)))
		binary.NativeEndian.PutUint16(h[24:], uint16(hdrlen))
		b = append(b, h...)
		for len(b) < hdrlen {
			b = append(b, 0)
		}
		b = append(b, frame...)
		for len(b)%8 != 0 {
			b = append(b, 0)
		}
		return b
	}
	f1 := []byte{1, 2, 3, 4, 5}
	f2 := []byte{9, 8, 7}
	buf := append(rec(f1, 26), rec(f2, 26)...)
	got := bpfRecords(buf, 16, 8)
	if len(got) != 2 || string(got[0]) != string(f1) || string(got[1]) != string(f2) {
		t.Fatalf("got %v", got)
	}
	// Truncated second record is dropped.
	got = bpfRecords(buf[:len(buf)-4], 16, 8)
	if len(got) != 1 {
		t.Fatalf("truncated: got %d records", len(got))
	}
	if len(bpfRecords(nil, 16, 8)) != 0 {
		t.Fatal("nil buffer")
	}
}

func TestDHCPFingerprintOptions(t *testing.T) {
	extra := []byte{55, 4, 1, 3, 6, 15, 60, 8, 'M', 'S', 'F', 'T', ' ', '5', '.', '0'}
	ev, ok := dhcpFromEthernet(dhcpTestFrameOpts(68, 67, byte(DHCPRequest), 0, 17, extra))
	if !ok {
		t.Fatal("not parsed")
	}
	if ev.ParamReq != "1,3,6,15" || ev.VendorClass != "MSFT 5.0" || ev.Hostname != "host" {
		t.Errorf("got %+v", ev)
	}
}
