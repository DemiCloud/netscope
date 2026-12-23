package netinfo

import (
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"time"
	"unicode"

	"golang.org/x/net/bpf"
)

// Passive layer-2 neighbour discovery: LLDP (IEEE 802.1AB) and CDP (Cisco
// proprietary). The decoders are pure functions over captured Ethernet frames
// and are safe on arbitrary input: every length is bounds-checked and a
// malformed frame is rejected whole.

const (
	etherTypeLLDP = 0x88CC

	l2ProtoLLDP = "LLDP"
	l2ProtoCDP  = "CDP"

	// maxL2String caps decoded text so a hostile frame cannot bloat the UI.
	maxL2String = 512
)

var (
	cdpMulticast  = net.HardwareAddr{0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcc}
	lldpMulticast = []net.HardwareAddr{
		{0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e}, // nearest bridge
		{0x01, 0x80, 0xc2, 0x00, 0x00, 0x03}, // nearest non-TPMR bridge
		{0x01, 0x80, 0xc2, 0x00, 0x00, 0x00}, // nearest customer bridge
	}
)

// L2DiscEvent is one LLDP or CDP advertisement observed passively.
type L2DiscEvent struct {
	Time         time.Time `json:"time"`
	Protocol     string    `json:"protocol"` // "LLDP" or "CDP"
	SrcMAC       string    `json:"src_mac"`
	Device       string    `json:"device"` // LLDP system name (else chassis ID); CDP device ID
	ChassisID    string    `json:"chassis_id,omitempty"`
	PortID       string    `json:"port_id,omitempty"`
	PortDesc     string    `json:"port_desc,omitempty"`
	Platform     string    `json:"platform,omitempty"`    // CDP platform
	Description  string    `json:"description,omitempty"` // LLDP system description; CDP software version
	Capabilities []string  `json:"capabilities,omitempty"`
	Addresses    []string  `json:"addresses,omitempty"` // management addresses
	TTL          int       `json:"ttl,omitempty"`       // seconds the advertisement stays valid
}

// l2DiscFromEthernet decodes an LLDP or CDP event from a captured frame.
func l2DiscFromEthernet(frame []byte) (L2DiscEvent, bool) {
	et, p, ok := etherPayload(frame)
	if !ok {
		return L2DiscEvent{}, false
	}
	dst := net.HardwareAddr(frame[0:6])
	src := net.HardwareAddr(frame[6:12]).String()
	switch {
	case et == etherTypeLLDP && isLLDPMulticast(dst):
		ev, ok := parseLLDP(p)
		ev.SrcMAC = src
		return ev, ok
	case et <= 1500 && dst.String() == cdpMulticast.String():
		if int(et) > len(p) {
			return L2DiscEvent{}, false
		}
		ev, ok := parseCDPFrame(p[:et])
		ev.SrcMAC = src
		return ev, ok
	}
	return L2DiscEvent{}, false
}

func isLLDPMulticast(a net.HardwareAddr) bool {
	for _, m := range lldpMulticast {
		if a.String() == m.String() {
			return true
		}
	}
	return false
}

// cleanL2String makes b safe to display: valid UTF-8, no control characters,
// bounded length.
func cleanL2String(b []byte) string {
	if len(b) > maxL2String {
		b = b[:maxL2String]
	}
	s := strings.ToValidUTF8(string(b), "\uFFFD")
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
	return strings.TrimSpace(s)
}

func hexBytes(b []byte) string {
	var sb strings.Builder
	for i, c := range b {
		if i > 0 {
			sb.WriteByte(':')
		}
		fmt.Fprintf(&sb, "%02x", c)
	}
	return sb.String()
}

// ---------------------------------------------------------------------------
// LLDP
// ---------------------------------------------------------------------------

// lldpCapNames are the System Capabilities bits (IEEE 802.1AB table 8-4).
var lldpCapNames = [...]string{"Other", "Repeater", "Bridge", "WLAN AP", "Router", "Telephone", "DOCSIS", "Station"}

// lldpID renders a Chassis ID or Port ID value. macSub is the subtype that
// carries a MAC address, netSub the one carrying a network address.
func lldpID(sub byte, v []byte, macSub, netSub byte) string {
	switch {
	case sub == macSub && len(v) == 6:
		return net.HardwareAddr(v).String()
	case sub == netSub && len(v) >= 2:
		return netAddr(v[0], v[1:])
	}
	for _, c := range v {
		if c < 0x20 || c > 0x7e {
			return hexBytes(v)
		}
	}
	return cleanL2String(v)
}

// netAddr renders an IANA address family number plus address bytes.
func netAddr(family byte, a []byte) string {
	switch {
	case family == 1 && len(a) == 4, family == 2 && len(a) == 16:
		return net.IP(a).String()
	case family == 6 && len(a) == 6:
		return net.HardwareAddr(a).String()
	}
	return hexBytes(a)
}

// parseLLDP decodes the TLVs of an LLDPDU (the frame payload after the
// EtherType). It returns false when a TLV overruns the frame, the mandatory
// Chassis ID or Port ID is missing. Parsing stops at the End TLV; trailing
// bytes (padding) are ignored.
func parseLLDP(p []byte) (L2DiscEvent, bool) {
	ev := L2DiscEvent{Time: time.Now(), Protocol: l2ProtoLLDP}
	var sysName string
	var haveChassis, havePort bool
	for len(p) >= 2 {
		hdr := binary.BigEndian.Uint16(p)
		typ, n := int(hdr>>9), int(hdr&0x1ff)
		p = p[2:]
		if n > len(p) {
			return L2DiscEvent{}, false
		}
		v := p[:n]
		p = p[n:]
		if typ == 0 { // End of LLDPDU
			break
		}
		switch typ {
		case 1: // Chassis ID: subtype + id
			if n < 2 {
				return L2DiscEvent{}, false
			}
			ev.ChassisID = lldpID(v[0], v[1:], 4, 5)
			haveChassis = true
		case 2: // Port ID
			if n < 2 {
				return L2DiscEvent{}, false
			}
			ev.PortID = lldpID(v[0], v[1:], 3, 4)
			havePort = true
		case 3: // TTL
			if n != 2 {
				return L2DiscEvent{}, false
			}
			ev.TTL = int(binary.BigEndian.Uint16(v))
		case 4:
			ev.PortDesc = cleanL2String(v)
		case 5:
			sysName = cleanL2String(v)
		case 6:
			ev.Description = cleanL2String(v)
		case 7: // System Capabilities: available, enabled
			if n != 4 {
				return L2DiscEvent{}, false
			}
			avail := binary.BigEndian.Uint16(v)
			for i, name := range lldpCapNames {
				if avail&(1<<i) != 0 {
					ev.Capabilities = append(ev.Capabilities, name)
				}
			}
		case 8: // Management Address
			if a, ok := lldpMgmtAddr(v); ok {
				ev.Addresses = append(ev.Addresses, a)
			}
		}
	}
	if !haveChassis || !havePort {
		return L2DiscEvent{}, false
	}
	ev.Device = sysName
	if ev.Device == "" {
		ev.Device = ev.ChassisID
	}
	return ev, true
}

// lldpMgmtAddr decodes a Management Address TLV value: address string length
// (covering subtype and address), address subtype, address, then interface
// and OID fields that are not needed.
func lldpMgmtAddr(v []byte) (string, bool) {
	if len(v) < 2 {
		return "", false
	}
	l := int(v[0])
	if l < 2 || l > len(v)-1 {
		return "", false
	}
	return netAddr(v[1], v[2:1+l]), true
}

// ---------------------------------------------------------------------------
// CDP
// ---------------------------------------------------------------------------

// cdpSNAP is the LLC/SNAP header of CDP: DSAP/SSAP AA, UI, OUI Cisco, PID 0x2000.
var cdpSNAP = []byte{0xaa, 0xaa, 0x03, 0x00, 0x00, 0x0c, 0x20, 0x00}

// cdpCaps are the Capabilities TLV bits.
var cdpCaps = [...]struct {
	bit  uint32
	name string
}{
	{0x01, "Router"}, {0x02, "Transparent Bridge"}, {0x04, "Source Route Bridge"},
	{0x08, "Switch"}, {0x10, "Host"}, {0x20, "IGMP"}, {0x40, "Repeater"},
	{0x80, "VoIP Phone"}, {0x100, "Remotely Managed"}, {0x200, "CVTA"}, {0x400, "Two-port MAC Relay"},
}

// parseCDPFrame decodes an 802.3 payload (LLC/SNAP header followed by the CDP
// PDU), already trimmed to the length field.
func parseCDPFrame(p []byte) (L2DiscEvent, bool) {
	if len(p) < len(cdpSNAP) || string(p[:len(cdpSNAP)]) != string(cdpSNAP) {
		return L2DiscEvent{}, false
	}
	return parseCDP(p[len(cdpSNAP):])
}

// cdpChecksum is the RFC 1071 ones-complement sum over an even-length PDU.
func cdpChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

// parseCDP decodes a CDP PDU: version (1 or 2), TTL, checksum, then TLVs with
// 2-byte type and 2-byte length (the length includes the 4-byte TLV header).
// The checksum is verified for even-length PDUs; odd lengths are accepted
// unchecked because implementations disagree on how to fold the last byte.
func parseCDP(p []byte) (L2DiscEvent, bool) {
	if len(p) < 4 || (p[0] != 1 && p[0] != 2) {
		return L2DiscEvent{}, false
	}
	if len(p)%2 == 0 && cdpChecksum(p) != 0 {
		return L2DiscEvent{}, false
	}
	ev := L2DiscEvent{Time: time.Now(), Protocol: l2ProtoCDP, TTL: int(p[1])}
	tlvs := p[4:]
	for len(tlvs) >= 4 {
		typ := binary.BigEndian.Uint16(tlvs)
		n := int(binary.BigEndian.Uint16(tlvs[2:]))
		if n < 4 || n > len(tlvs) {
			return L2DiscEvent{}, false
		}
		v := tlvs[4:n]
		tlvs = tlvs[n:]
		switch typ {
		case 0x0001:
			ev.Device = cleanL2String(v)
		case 0x0002:
			ev.Addresses = cdpAddresses(v)
		case 0x0003:
			ev.PortID = cleanL2String(v)
		case 0x0004:
			if len(v) >= 4 {
				c := binary.BigEndian.Uint32(v)
				for _, e := range cdpCaps {
					if c&e.bit != 0 {
						ev.Capabilities = append(ev.Capabilities, e.name)
					}
				}
			}
		case 0x0005:
			ev.Description = cleanL2String(v)
		case 0x0006:
			ev.Platform = cleanL2String(v)
		}
	}
	if ev.Device == "" {
		return L2DiscEvent{}, false
	}
	return ev, true
}

// cdpAddresses decodes the Addresses TLV value: a 4-byte count then, per
// address, protocol type (1 = NLPID, 2 = 802.2), protocol length, protocol,
// address length (2 bytes), address. Unknown protocols are skipped.
func cdpAddresses(v []byte) []string {
	if len(v) < 4 {
		return nil
	}
	count := int(binary.BigEndian.Uint32(v))
	v = v[4:]
	var out []string
	for i := 0; i < count && len(v) >= 2; i++ {
		ptype, plen := v[0], int(v[1])
		if len(v) < 2+plen+2 {
			break
		}
		proto := v[2 : 2+plen]
		alen := int(binary.BigEndian.Uint16(v[2+plen:]))
		if len(v) < 2+plen+2+alen {
			break
		}
		addr := v[2+plen+2 : 2+plen+2+alen]
		v = v[2+plen+2+alen:]
		switch {
		case ptype == 1 && plen == 1 && proto[0] == 0xcc && alen == 4:
			out = append(out, net.IP(addr).String())
		case ptype == 2 && plen == 8 && string(proto) == "\xaa\xaa\x03\x00\x00\x00\x86\xdd" && alen == 16:
			out = append(out, net.IP(addr).String())
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// Capture filter
// ---------------------------------------------------------------------------

// l2DiscFilter is a classic BPF program accepting frames with EtherType
// 0x88CC (LLDP) or destination 01:00:0c:cc:cc:cc (CDP).
func l2DiscFilter() []bpf.RawInstruction {
	prog, err := bpf.Assemble([]bpf.Instruction{
		bpf.LoadAbsolute{Off: 12, Size: 2},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: etherTypeLLDP, SkipTrue: 4},
		bpf.LoadAbsolute{Off: 0, Size: 4},
		bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: 0x01000ccc, SkipTrue: 3},
		bpf.LoadAbsolute{Off: 4, Size: 2},
		bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: 0xcccc, SkipTrue: 1},
		bpf.RetConstant{Val: 65535},
		bpf.RetConstant{Val: 0},
	})
	if err != nil {
		panic("netinfo: l2disc filter: " + err.Error())
	}
	return prog
}
