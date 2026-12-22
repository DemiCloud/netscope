package scan

import (
	"bytes"
	"net"
	"testing"

	"golang.org/x/net/bpf"
)

func TestARPRequestGolden(t *testing.T) {
	got := buildARPRequest(net.HardwareAddr{2, 0, 0, 0, 0, 1}, net.ParseIP("192.0.2.1"), net.ParseIP("192.0.2.9"))
	want := append([]byte{
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 2, 0, 0, 0, 0, 1, 0x08, 0x06, // ethernet
		0, 1, 8, 0, 6, 4, 0, 1, // htype ptype hlen plen op=request
		2, 0, 0, 0, 0, 1, 192, 0, 2, 1, // sender
		0, 0, 0, 0, 0, 0, 192, 0, 2, 9, // target
	}, make([]byte, 18)...)
	if !bytes.Equal(got, want) {
		t.Fatalf("frame mismatch:\n got %x\nwant %x", got, want)
	}
}

func TestParseARPReply(t *testing.T) {
	f := buildARPRequest(net.HardwareAddr{2, 0, 0, 0, 0, 7}, net.ParseIP("192.0.2.7"), net.ParseIP("192.0.2.1"))
	if _, _, ok := parseARPReply(f); ok {
		t.Fatal("request parsed as reply")
	}
	f[21] = arpOpReply
	ip, mac, ok := parseARPReply(f)
	if !ok || ip.String() != "192.0.2.7" || mac.String() != "02:00:00:00:00:07" {
		t.Fatalf("got %v %v %v", ip, mac, ok)
	}
	if _, _, ok := parseARPReply(f[:20]); ok {
		t.Fatal("short frame accepted")
	}
}

func TestARPFilter(t *testing.T) {
	raw := arpFilter()
	insns, ok := bpf.Disassemble(raw)
	if !ok {
		t.Fatal("disassemble")
	}
	vm, err := bpf.NewVM(insns)
	if err != nil {
		t.Fatal(err)
	}
	arp := buildARPRequest(net.HardwareAddr{2, 0, 0, 0, 0, 1}, net.ParseIP("192.0.2.1"), net.ParseIP("192.0.2.9"))
	if n, _ := vm.Run(arp); n == 0 {
		t.Error("ARP rejected")
	}
	ip := append([]byte{}, arp...)
	ip[12], ip[13] = 0x08, 0x00
	if n, _ := vm.Run(ip); n != 0 {
		t.Error("IPv4 accepted")
	}
}
