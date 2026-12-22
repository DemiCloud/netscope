package netinfo

import (
	"encoding/binary"

	"golang.org/x/net/bpf"
)

// Pure helpers for BSD Berkeley Packet Filter capture. They carry no syscalls
// so they can be unit-tested on any OS; the device handling lives in
// bpf_freebsd.go.

const (
	etherHeaderLen = 14
	etherTypeIPv4  = 0x0800
	etherTypeVLAN  = 0x8100
)

// bpfRecords splits a buffer returned by read(2) on a BPF device into the
// captured frames. Each record is a struct bpf_hdr (a struct timeval of
// tvSize bytes, then caplen u32, datalen u32, hdrlen u16) followed by the
// frame at offset hdrlen; records are padded to wordSize (BPF_ALIGNMENT is
// sizeof(long)). Truncated trailing data is ignored.
func bpfRecords(buf []byte, tvSize, wordSize int) [][]byte {
	var out [][]byte
	need := tvSize + 10 // caplen, datalen, hdrlen
	for len(buf) >= need {
		caplen := int(binary.NativeEndian.Uint32(buf[tvSize:]))
		hdrlen := int(binary.NativeEndian.Uint16(buf[tvSize+8:]))
		if hdrlen < need || hdrlen > len(buf) || caplen > len(buf)-hdrlen {
			break
		}
		out = append(out, buf[hdrlen:hdrlen+caplen])
		adv := (hdrlen + caplen + wordSize - 1) &^ (wordSize - 1)
		if adv >= len(buf) {
			break
		}
		buf = buf[adv:]
	}
	return out
}

// etherPayload returns the EtherType and payload of an Ethernet II frame,
// skipping one 802.1Q tag if present.
func etherPayload(frame []byte) (uint16, []byte, bool) {
	if len(frame) < etherHeaderLen {
		return 0, nil, false
	}
	et := binary.BigEndian.Uint16(frame[12:14])
	p := frame[etherHeaderLen:]
	if et == etherTypeVLAN {
		if len(p) < 4 {
			return 0, nil, false
		}
		et = binary.BigEndian.Uint16(p[2:4])
		p = p[4:]
	}
	return et, p, true
}

// dhcpFromEthernet decodes a DHCP event from a captured Ethernet frame.
func dhcpFromEthernet(frame []byte) (DHCPEvent, bool) {
	et, p, ok := etherPayload(frame)
	if !ok || et != etherTypeIPv4 {
		return DHCPEvent{}, false
	}
	return parseDHCPPacket(p)
}

// dhcpFilter is a classic BPF program accepting unfragmented IPv4/UDP frames
// whose source or destination port is 67 or 68.
func dhcpFilter() []bpf.RawInstruction {
	prog, err := bpf.Assemble([]bpf.Instruction{
		bpf.LoadAbsolute{Off: 12, Size: 2},
		bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: etherTypeIPv4, SkipTrue: 12},
		bpf.LoadAbsolute{Off: 23, Size: 1},
		bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: ipProtoUDP, SkipTrue: 10},
		bpf.LoadAbsolute{Off: 20, Size: 2},
		bpf.JumpIf{Cond: bpf.JumpBitsSet, Val: 0x1fff, SkipTrue: 8},
		bpf.LoadMemShift{Off: 14},
		bpf.LoadIndirect{Off: 14, Size: 2}, // UDP source port
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: dhcpBootpPort, SkipTrue: 4},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: dhcpClientPort, SkipTrue: 3},
		bpf.LoadIndirect{Off: 16, Size: 2}, // UDP destination port
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: dhcpBootpPort, SkipTrue: 1},
		bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: dhcpClientPort, SkipTrue: 1},
		bpf.RetConstant{Val: 65535},
		bpf.RetConstant{Val: 0},
	})
	if err != nil {
		panic("netinfo: dhcp filter: " + err.Error())
	}
	return prog
}
