package netinfo

import (
	"encoding/binary"
	"net"
	"sort"
	"strings"
	"time"

	"golang.org/x/net/bpf"
	"golang.org/x/net/dns/dnsmessage"
)

// Passive IPv6 neighbour evidence: ICMPv6 Neighbor Solicitation and Neighbor
// Advertisement (RFC 4861) and mDNS responses to ff02::fb (RFC 6762). The
// decoders are pure functions over captured Ethernet frames and are safe on
// arbitrary input: every length is bounds-checked, the on-link checks the RFCs
// require are enforced, and a malformed frame is rejected whole.

const (
	etherTypeIPv6 = 0x86DD

	ndpKindNS   = "NS"
	ndpKindNA   = "NA"
	ndpKindMDNS = "mDNS"

	icmpv6NS = 135
	icmpv6NA = 136

	ipv6HeaderLen   = 40
	ipProtoICMPv6   = 58
	mdnsPort        = 5353
	maxMDNSRecords  = 64
	maxV6TableCells = 8192
)

var mdnsGroupV6 = net.ParseIP("ff02::fb")

// NDPEvent is one passively observed IPv6 neighbour message.
type NDPEvent struct {
	Time   time.Time  `json:"time"`
	Kind   string     `json:"kind"`                // "NS", "NA" or "mDNS"
	SrcMAC string     `json:"src_mac"`             // Ethernet source address of the frame
	SrcIP  string     `json:"src_ip"`              // IPv6 source ("::" for duplicate address detection)
	DstIP  string     `json:"dst_ip"`              // IPv6 destination
	Target string     `json:"target,omitempty"`    // NS/NA target address
	Link   string     `json:"link,omitempty"`      // NS source / NA target link-layer option
	Router bool       `json:"router,omitempty"`    // NA R flag
	Solic  bool       `json:"solicited,omitempty"` // NA S flag
	Over   bool       `json:"override,omitempty"`  // NA O flag
	Names  []MDNSAddr `json:"names,omitempty"`     // mDNS A/AAAA records
}

// MDNSAddr is one address record from an mDNS response.
type MDNSAddr struct {
	Name string `json:"name"`
	Addr string `json:"addr"`
}

// ndpFromEthernet decodes an NS, NA or mDNS-over-IPv6 event from a frame.
func ndpFromEthernet(frame []byte) (NDPEvent, bool) {
	et, p, ok := etherPayload(frame)
	if !ok || et != etherTypeIPv6 || len(p) < ipv6HeaderLen || p[0]>>4 != 6 {
		return NDPEvent{}, false
	}
	plen := int(binary.BigEndian.Uint16(p[4:6]))
	if plen == 0 || ipv6HeaderLen+plen > len(p) {
		return NDPEvent{}, false
	}
	next, hop := p[6], p[7]
	src, dst := net.IP(p[8:24]), net.IP(p[24:40])
	body := p[ipv6HeaderLen : ipv6HeaderLen+plen]
	// Both protocols are link-local by definition: a hop limit below 255
	// means the packet was routed and is not trustworthy evidence.
	if hop != 255 {
		return NDPEvent{}, false
	}
	ev := NDPEvent{SrcMAC: net.HardwareAddr(frame[6:12]).String(), SrcIP: src.String(), DstIP: dst.String()}
	switch next {
	case ipProtoICMPv6:
		if v6Checksum(src, dst, ipProtoICMPv6, body) != 0xffff {
			return NDPEvent{}, false
		}
		return parseNDP(ev, src, dst, body)
	case ipProtoUDP:
		if len(body) < 8 || !dst.Equal(mdnsGroupV6) || binary.BigEndian.Uint16(body[2:4]) != mdnsPort ||
			int(binary.BigEndian.Uint16(body[4:6])) != len(body) || v6Checksum(src, dst, ipProtoUDP, body) != 0xffff {
			return NDPEvent{}, false
		}
		return parseMDNSv6(ev, body[8:])
	}
	return NDPEvent{}, false
}

// parseNDP decodes an NS or NA ICMPv6 message (RFC 4861 sections 4.3, 4.4, 7.1).
func parseNDP(ev NDPEvent, src, dst net.IP, m []byte) (NDPEvent, bool) {
	if len(m) < 24 || m[1] != 0 {
		return NDPEvent{}, false
	}
	target := net.IP(m[8:24])
	if target.IsMulticast() {
		return NDPEvent{}, false
	}
	ev.Target = target.String()
	var wantOpt byte
	switch m[0] {
	case icmpv6NS:
		ev.Kind, wantOpt = ndpKindNS, 1 // source link-layer address
		if src.IsUnspecified() && !dst.IsMulticast() {
			return NDPEvent{}, false
		}
	case icmpv6NA:
		ev.Kind, wantOpt = ndpKindNA, 2 // target link-layer address
		ev.Router, ev.Solic, ev.Over = m[4]&0x80 != 0, m[4]&0x40 != 0, m[4]&0x20 != 0
		if dst.IsMulticast() && ev.Solic {
			return NDPEvent{}, false
		}
	default:
		return NDPEvent{}, false
	}
	for o := m[24:]; len(o) > 0; {
		if len(o) < 2 || o[1] == 0 || int(o[1])*8 > len(o) {
			return NDPEvent{}, false // zero-length or truncated option
		}
		n := int(o[1]) * 8
		if o[0] == wantOpt && n == 8 && ev.Link == "" {
			ev.Link = net.HardwareAddr(o[2:8]).String()
		}
		o = o[n:]
	}
	if ev.Kind == ndpKindNS && src.IsUnspecified() {
		ev.Link = "" // RFC 4861 7.1.1: no source option with an unspecified source
	}
	return ev, true
}

// parseMDNSv6 decodes the address records of an mDNS response.
func parseMDNSv6(ev NDPEvent, msg []byte) (NDPEvent, bool) {
	var p dnsmessage.Parser
	h, err := p.Start(msg)
	if err != nil || !h.Response {
		return NDPEvent{}, false
	}
	if err := p.SkipAllQuestions(); err != nil {
		return NDPEvent{}, false
	}
	ev.Kind = ndpKindMDNS
	sections := []struct {
		header func() (dnsmessage.ResourceHeader, error)
		skip   func() error
	}{
		{p.AnswerHeader, p.SkipAnswer},
		{p.AdditionalHeader, p.SkipAdditional},
	}
	for i, sec := range sections {
		if i == 1 && p.SkipAllAuthorities() != nil {
			return NDPEvent{}, false
		}
		for {
			rh, err := sec.header()
			if err == dnsmessage.ErrSectionDone {
				break
			}
			if err != nil {
				return NDPEvent{}, false
			}
			var addr string
			switch rh.Type {
			case dnsmessage.TypeA:
				r, err := p.AResource()
				if err != nil {
					return NDPEvent{}, false
				}
				addr = net.IP(r.A[:]).String()
			case dnsmessage.TypeAAAA:
				r, err := p.AAAAResource()
				if err != nil {
					return NDPEvent{}, false
				}
				addr = net.IP(r.AAAA[:]).String()
			default:
				if sec.skip() != nil {
					return NDPEvent{}, false
				}
				continue
			}
			if len(ev.Names) < maxMDNSRecords {
				ev.Names = append(ev.Names, MDNSAddr{Name: strings.ToLower(rh.Name.String()), Addr: addr})
			}
		}
	}
	return ev, len(ev.Names) > 0
}

// v6Checksum returns the folded one's-complement sum of the IPv6 pseudo
// header and the upper-layer message; a valid message sums to 0xffff.
func v6Checksum(src, dst net.IP, proto byte, msg []byte) uint16 {
	var sum uint32
	add := func(b []byte) {
		for i := 0; i+1 < len(b); i += 2 {
			sum += uint32(b[i])<<8 | uint32(b[i+1])
		}
		if len(b)%2 == 1 {
			sum += uint32(b[len(b)-1]) << 8
		}
	}
	add(src.To16())
	add(dst.To16())
	var tail [8]byte
	binary.BigEndian.PutUint32(tail[0:4], uint32(len(msg)))
	tail[7] = proto
	add(tail[:])
	add(msg)
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return uint16(sum)
}

// ndpFilter selects IPv6 frames that may carry an NS, NA or mDNS message.
func ndpFilter() []bpf.RawInstruction {
	prog, err := bpf.Assemble([]bpf.Instruction{
		// X holds the 802.1Q tag length (0 or 4) for the indexed loads.
		/* 0 */ bpf.LoadAbsolute{Off: 12, Size: 2},
		/* 1 */ bpf.JumpIf{Cond: bpf.JumpEqual, Val: etherTypeIPv6, SkipTrue: 5},
		/* 2 */ bpf.JumpIf{Cond: bpf.JumpEqual, Val: etherTypeVLAN, SkipFalse: 8},
		/* 3 */ bpf.LoadAbsolute{Off: 16, Size: 2}, // inner ethertype
		/* 4 */ bpf.JumpIf{Cond: bpf.JumpEqual, Val: etherTypeIPv6, SkipFalse: 6},
		/* 5 */ bpf.LoadConstant{Dst: bpf.RegX, Val: 4},
		/* 6 */ bpf.Jump{Skip: 1},
		/* 7 */ bpf.LoadConstant{Dst: bpf.RegX, Val: 0},
		/* 8 */ bpf.LoadIndirect{Off: 20, Size: 1}, // next header
		/* 9 */ bpf.JumpIf{Cond: bpf.JumpEqual, Val: ipProtoICMPv6, SkipTrue: 2},
		/* 10 */ bpf.JumpIf{Cond: bpf.JumpEqual, Val: ipProtoUDP, SkipTrue: 5},
		/* 11 */ bpf.RetConstant{Val: 0},
		/* 12 */ bpf.LoadIndirect{Off: 54, Size: 1}, // ICMPv6 type
		/* 13 */ bpf.JumpIf{Cond: bpf.JumpEqual, Val: icmpv6NS, SkipTrue: 5},
		/* 14 */ bpf.JumpIf{Cond: bpf.JumpEqual, Val: icmpv6NA, SkipTrue: 4},
		/* 15 */ bpf.RetConstant{Val: 0},
		/* 16 */ bpf.LoadIndirect{Off: 56, Size: 2}, // UDP destination port
		/* 17 */ bpf.JumpIf{Cond: bpf.JumpEqual, Val: mdnsPort, SkipTrue: 1},
		/* 18 */ bpf.RetConstant{Val: 0},
		/* 19 */ bpf.RetConstant{Val: 65535},
	})
	if err != nil {
		panic("netinfo: ndp filter: " + err.Error())
	}
	return prog
}

// ---------------------------------------------------------------------------
// Per-host address correlation
// ---------------------------------------------------------------------------

// Address scopes reported by V6Scope.
const (
	ScopeLinkLocal = "link-local"
	ScopeULA       = "ula"
	ScopeGlobal    = "global"
	ScopeOther     = "other"
)

// V6Scope classifies an IPv6 address: fe80::/10 link-local, fc00::/7
// unique-local, 2000::/3 global unicast, otherwise "other". It returns ""
// for anything that is not a usable host address (not IPv6, unspecified,
// loopback, multicast, IPv4-mapped).
func V6Scope(ip net.IP) string {
	if ip.To4() != nil || len(ip) != net.IPv6len || ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() {
		return ""
	}
	switch {
	case ip[0] == 0xfe && ip[1]&0xc0 == 0x80:
		return ScopeLinkLocal
	case ip[0]&0xfe == 0xfc:
		return ScopeULA
	case ip[0]&0xe0 == 0x20:
		return ScopeGlobal
	}
	return ScopeOther
}

// V6Addr is one IPv6 address attributed to a host.
type V6Addr struct {
	IP    string    `json:"ip"`
	Scope string    `json:"scope"`
	MAC   string    `json:"mac"`
	Seen  time.Time `json:"seen"`
}

// V6Table correlates IPv6 (and mDNS-announced IPv4) addresses with link-layer
// addresses. The MAC is the join key: every address bound to the same MAC
// belongs to one host. It is not safe for concurrent use.
type V6Table struct {
	cells map[string]V6Addr // IP text -> latest binding; IPv4 entries come from mDNS only
}

// NewV6Table returns an empty table.
func NewV6Table() *V6Table { return &V6Table{cells: map[string]V6Addr{}} }

// usableMAC reports whether s is a unicast, non-zero hardware address.
func usableMAC(s string) bool {
	hw, err := net.ParseMAC(s)
	return err == nil && len(hw) == 6 && hw[0]&1 == 0 && s != "00:00:00:00:00:00"
}

func (t *V6Table) bind(ip, mac string, now time.Time) {
	a := net.ParseIP(ip)
	if a == nil || !usableMAC(mac) {
		return
	}
	scope := V6Scope(a)
	if a.To4() != nil {
		if a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() {
			return
		}
		scope = "ipv4"
	} else if scope == "" {
		return
	}
	key := a.String()
	if _, ok := t.cells[key]; !ok && len(t.cells) >= maxV6TableCells {
		return
	}
	t.cells[key] = V6Addr{IP: key, Scope: scope, MAC: mac, Seen: now}
}

// Observe folds one event into the table.
//
// NS binds its source address to the source link-layer option (else the
// frame's source MAC). NA binds the target to its link-layer option (else the
// frame's source MAC) and the IPv6 source to the frame's source MAC. For
// mDNS, only names the sender announced for its own source address are
// attributed to it, so a proxy answering for others does not mislead.
func (t *V6Table) Observe(ev NDPEvent, now time.Time) {
	switch ev.Kind {
	case ndpKindNS:
		mac := ev.Link
		if mac == "" {
			mac = ev.SrcMAC
		}
		t.bind(ev.SrcIP, mac, now)
	case ndpKindNA:
		mac := ev.Link
		if mac == "" {
			mac = ev.SrcMAC
		}
		t.bind(ev.Target, mac, now)
		if ev.SrcIP != ev.Target && ev.Link == "" {
			t.bind(ev.SrcIP, ev.SrcMAC, now)
		}
	case ndpKindMDNS:
		own := map[string]bool{}
		for _, r := range ev.Names {
			if r.Addr == ev.SrcIP {
				own[r.Name] = true
			}
		}
		t.bind(ev.SrcIP, ev.SrcMAC, now)
		for _, r := range ev.Names {
			if own[r.Name] {
				t.bind(r.Addr, ev.SrcMAC, now)
			}
		}
	}
}

// scopeRank orders link-local, ULA, global, other.
func scopeRank(s string) int {
	switch s {
	case ScopeLinkLocal:
		return 0
	case ScopeULA:
		return 1
	case ScopeGlobal:
		return 2
	}
	return 3
}

// AddrsForMAC lists the IPv6 addresses bound to mac, link-local first.
func (t *V6Table) AddrsForMAC(mac string) []V6Addr {
	var out []V6Addr
	for _, a := range t.cells {
		if a.MAC == mac && a.Scope != "ipv4" {
			out = append(out, a)
		}
	}
	sortV6(out)
	return out
}

// MACFor returns the MAC bound to ip (IPv6, or IPv4 learned from mDNS), or "".
func (t *V6Table) MACFor(ip string) string {
	if a := net.ParseIP(ip); a != nil {
		return t.cells[a.String()].MAC
	}
	return ""
}

// IPv4ForMAC lists IPv4 addresses mDNS attributed to mac.
func (t *V6Table) IPv4ForMAC(mac string) []string {
	var out []string
	for _, a := range t.cells {
		if a.MAC == mac && a.Scope == "ipv4" {
			out = append(out, a.IP)
		}
	}
	sort.Strings(out)
	return out
}

// Entries lists every IPv6 binding, ordered by MAC then scope.
func (t *V6Table) Entries() []V6Addr {
	var out []V6Addr
	for _, a := range t.cells {
		if a.Scope != "ipv4" {
			out = append(out, a)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].MAC != out[j].MAC {
			return out[i].MAC < out[j].MAC
		}
		return lessV6(out[i], out[j])
	})
	return out
}

func sortV6(a []V6Addr) { sort.Slice(a, func(i, j int) bool { return lessV6(a[i], a[j]) }) }

func lessV6(a, b V6Addr) bool {
	if ra, rb := scopeRank(a.Scope), scopeRank(b.Scope); ra != rb {
		return ra < rb
	}
	return a.IP < b.IP
}
