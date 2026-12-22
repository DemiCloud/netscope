package scan

import (
	"encoding/binary"
	"net"

	"golang.org/x/net/bpf"
)

// Pure ARP-over-Ethernet frame helpers used by the BPF based ARP sweep
// (arp_freebsd.go). No OS dependency, so they are testable everywhere.

const (
	etherTypeARP  = 0x0806
	arpFrameLen   = 14 + 28
	arpOpRequest  = 1
	arpOpReply    = 2
	arpMinPayload = 60 // Ethernet minimum frame size without FCS
)

// buildARPRequest returns a broadcast "who-has dstIP tell srcIP" frame padded
// to the Ethernet minimum.
func buildARPRequest(srcMAC net.HardwareAddr, srcIP, dstIP net.IP) []byte {
	f := make([]byte, arpMinPayload)
	for i := 0; i < 6; i++ {
		f[i] = 0xff
	}
	copy(f[6:12], srcMAC)
	binary.BigEndian.PutUint16(f[12:], etherTypeARP)
	a := f[14:]
	binary.BigEndian.PutUint16(a[0:], 1)      // hardware type: Ethernet
	binary.BigEndian.PutUint16(a[2:], 0x0800) // protocol type: IPv4
	a[4], a[5] = 6, 4
	binary.BigEndian.PutUint16(a[6:], arpOpRequest)
	copy(a[8:14], srcMAC)
	copy(a[14:18], srcIP.To4())
	// target hardware address left zero
	copy(a[24:28], dstIP.To4())
	return f
}

// parseARPReply extracts the sender IP and MAC from an ARP reply frame.
func parseARPReply(frame []byte) (net.IP, net.HardwareAddr, bool) {
	if len(frame) < arpFrameLen || binary.BigEndian.Uint16(frame[12:]) != etherTypeARP {
		return nil, nil, false
	}
	a := frame[14:]
	if binary.BigEndian.Uint16(a[0:]) != 1 || binary.BigEndian.Uint16(a[2:]) != 0x0800 ||
		a[4] != 6 || a[5] != 4 || binary.BigEndian.Uint16(a[6:]) != arpOpReply {
		return nil, nil, false
	}
	mac := make(net.HardwareAddr, 6)
	copy(mac, a[8:14])
	ip := make(net.IP, 4)
	copy(ip, a[14:18])
	return ip, mac, true
}

// arpFilter is a classic BPF program accepting only ARP frames.
func arpFilter() []bpf.RawInstruction {
	prog, err := bpf.Assemble([]bpf.Instruction{
		bpf.LoadAbsolute{Off: 12, Size: 2},
		bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: etherTypeARP, SkipTrue: 1},
		bpf.RetConstant{Val: 65535},
		bpf.RetConstant{Val: 0},
	})
	if err != nil {
		panic("scan: arp filter: " + err.Error())
	}
	return prog
}
