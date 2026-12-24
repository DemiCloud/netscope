package scan

import (
	"encoding/binary"
	"fmt"
	"net"
	"strings"
)

// Extra stack tests after Nmap's ECN, T5-T7 and IE probes. They are recorded
// as compact strings in SYNProbeInfo; none casts a vote yet, because a rule
// needs captures from real hosts to be more than a guess.

// TCP flag bits.
const (
	tcpFIN = 0x01
	tcpSYN = 0x02
	tcpRST = 0x04
	tcpPSH = 0x08
	tcpACK = 0x10
	tcpURG = 0x20
	tcpECE = 0x40
	tcpCWR = 0x80
)

// tcpProbe describes one crafted TCP segment.
type tcpProbe struct {
	srcPort, dstPort uint16
	seq, ack         uint32
	flags            byte
	win              uint16
	opts             []byte
	df               bool
}

// buildTCPPacket crafts an IPv4/TCP packet for p.
func buildTCPPacket(srcIP, dstIP net.IP, p tcpProbe, ipid uint16) []byte {
	n := 40 + len(p.opts)
	pkt := make([]byte, n)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(n))
	binary.BigEndian.PutUint16(pkt[4:6], ipid)
	if p.df {
		pkt[6] = 0x40
	}
	pkt[8], pkt[9] = 64, 6
	copy(pkt[12:16], srcIP.To4())
	copy(pkt[16:20], dstIP.To4())

	tcp := pkt[20:]
	binary.BigEndian.PutUint16(tcp[0:2], p.srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], p.dstPort)
	binary.BigEndian.PutUint32(tcp[4:8], p.seq)
	binary.BigEndian.PutUint32(tcp[8:12], p.ack)
	tcp[12] = byte((20+len(p.opts))/4) << 4
	tcp[13] = p.flags
	binary.BigEndian.PutUint16(tcp[14:16], p.win)
	copy(tcp[20:], p.opts)

	binary.BigEndian.PutUint16(pkt[10:12], internetChecksum(pkt[:20]))
	binary.BigEndian.PutUint16(tcp[16:18], tcpChecksum(srcIP.To4(), dstIP.To4(), tcp))
	return pkt
}

// buildEchoPacket crafts an IPv4 ICMP echo request with the given DF bit, TOS,
// code and payload length.
func buildEchoPacket(srcIP, dstIP net.IP, id, seq uint16, df bool, tos, code byte, dataLen int) []byte {
	n := 28 + dataLen
	pkt := make([]byte, n)
	pkt[0], pkt[1] = 0x45, tos
	binary.BigEndian.PutUint16(pkt[2:4], uint16(n))
	binary.BigEndian.PutUint16(pkt[4:6], id^0x5a5a)
	if df {
		pkt[6] = 0x40
	}
	pkt[8], pkt[9] = 64, 1
	copy(pkt[12:16], srcIP.To4())
	copy(pkt[16:20], dstIP.To4())
	icmp := pkt[20:]
	icmp[0], icmp[1] = 8, code
	binary.BigEndian.PutUint16(icmp[4:6], id)
	binary.BigEndian.PutUint16(icmp[6:8], seq)
	for i := 8; i < len(icmp); i++ {
		icmp[i] = 0x43 // 'C'
	}
	binary.BigEndian.PutUint16(icmp[2:4], internetChecksum(icmp))
	binary.BigEndian.PutUint16(pkt[10:12], internetChecksum(pkt[:20]))
	return pkt
}

// tcpReply is a parsed TCP segment from the target.
type tcpReply struct {
	ttl      uint8
	df       bool
	seq, ack uint32
	flags    byte
	win      uint16
	urg      uint16
	rsvd     bool // a reserved TCP header bit is set
	dataLen  int
	srcPort  uint16
	dstPort  uint16
}

// parseTCPReply decodes a raw IPv4 packet from target whose destination port
// satisfies portOK.
func parseTCPReply(buf []byte, target net.IP, portOK func(uint16) bool) (tcpReply, bool) {
	if len(buf) < 40 {
		return tcpReply{}, false
	}
	ihl := int(buf[0]&0x0F) * 4
	if ihl < 20 || len(buf) < ihl+20 || buf[9] != 6 || !net.IP(buf[12:16]).Equal(target) {
		return tcpReply{}, false
	}
	tcp := buf[ihl:]
	dst := binary.BigEndian.Uint16(tcp[2:4])
	if !portOK(dst) {
		return tcpReply{}, false
	}
	off := int(tcp[12]>>4) * 4
	r := tcpReply{
		ttl: buf[8], df: buf[6]&0x40 != 0,
		seq: binary.BigEndian.Uint32(tcp[4:8]), ack: binary.BigEndian.Uint32(tcp[8:12]),
		flags: tcp[13], win: binary.BigEndian.Uint16(tcp[14:16]), urg: binary.BigEndian.Uint16(tcp[18:20]),
		rsvd:    tcp[12]&0x0E != 0,
		srcPort: binary.BigEndian.Uint16(tcp[0:2]), dstPort: dst,
	}
	if off >= 20 && len(tcp) >= off {
		r.dataLen = len(tcp) - off
	}
	return r, true
}

// flagString renders TCP flags in Nmap's letter order (E C U A P R S F).
func flagString(f byte) string {
	var b strings.Builder
	for _, x := range []struct {
		bit byte
		c   byte
	}{{tcpECE, 'E'}, {tcpCWR, 'C'}, {tcpURG, 'U'}, {tcpACK, 'A'}, {tcpPSH, 'P'}, {tcpRST, 'R'}, {tcpSYN, 'S'}, {tcpFIN, 'F'}} {
		if f&x.bit != 0 {
			b.WriteByte(x.c)
		}
	}
	return b.String()
}

// ackRel names how a reply's ack number relates to the probe's sequence
// number: Z zero, S same, S+ one more, O other.
func ackRel(ack, probeSeq uint32) string {
	switch ack {
	case 0:
		return "Z"
	case probeSeq:
		return "S"
	case probeSeq + 1:
		return "S+"
	}
	return "O"
}

// seqRel names how a reply's sequence number relates to the probe's ack
// number: Z zero, A same, A+ one more, O other.
func seqRel(seq, probeAck uint32) string {
	switch seq {
	case 0:
		return "Z"
	case probeAck:
		return "A"
	case probeAck + 1:
		return "A+"
	}
	return "O"
}

// quirks reports Nmap's Q field: R reserved bit set, U urgent pointer nonzero
// while URG is clear.
func quirks(r tcpReply) string {
	q := ""
	if r.rsvd {
		q += "R"
	}
	if r.urg != 0 && r.flags&tcpURG == 0 {
		q += "U"
	}
	return q
}

// summarizeClosed renders the reply to a probe aimed at a closed port, or
// "R=N" when none came. rel is how the reply number is compared with the probe.
func summarizeClosed(name string, r *tcpReply, rel string) string {
	if r == nil {
		return name + "[R=N]"
	}
	df := "N"
	if r.df {
		df = "Y"
	}
	s := fmt.Sprintf("%s[R=Y DF=%s TG=%d W=%d F=%s %s", name, df, initialTTL(r.ttl), r.win, flagString(r.flags), rel)
	if q := quirks(*r); q != "" {
		s += " Q=" + q
	}
	if r.dataLen > 0 {
		s += fmt.Sprintf(" D=%d", r.dataLen)
	}
	return s + "]"
}

// summarizeECN renders the answer to a SYN with ECE and CWR set: CC is Y when
// ECN is supported, N when ignored, S when echoed unchanged, O otherwise.
func summarizeECN(r *tcpReply) string {
	if r == nil || r.flags&(tcpSYN|tcpACK) != tcpSYN|tcpACK {
		return ""
	}
	cc := "O"
	switch ece, cwr := r.flags&tcpECE != 0, r.flags&tcpCWR != 0; {
	case ece && !cwr:
		cc = "Y"
	case !ece && !cwr:
		cc = "N"
	case ece && cwr:
		cc = "S"
	}
	s := "CC=" + cc
	if q := quirks(*r); q != "" {
		s += " Q=" + q
	}
	return s
}

// echoReply is a parsed ICMP echo reply.
type echoReply struct {
	ttl  uint8
	df   bool
	code uint8
	seq  uint16
}

// parseEchoReply decodes a raw IPv4 ICMP echo reply from target carrying id.
func parseEchoReply(buf []byte, target net.IP, id uint16) (echoReply, bool) {
	if len(buf) < 28 {
		return echoReply{}, false
	}
	ihl := int(buf[0]&0x0F) * 4
	if ihl < 20 || len(buf) < ihl+8 || buf[9] != 1 || !net.IP(buf[12:16]).Equal(target) {
		return echoReply{}, false
	}
	icmp := buf[ihl:]
	if icmp[0] != 0 || binary.BigEndian.Uint16(icmp[4:6]) != id {
		return echoReply{}, false
	}
	return echoReply{ttl: buf[8], df: buf[6]&0x40 != 0, code: icmp[1], seq: binary.BigEndian.Uint16(icmp[6:8])}, true
}

// summarizeEcho renders the answers to the two Nmap-style echo probes (first
// with DF set and code 9, second without DF and with code 0). DFI is N when
// neither reply has DF, S when each copies its probe, Y when both have it, O
// otherwise; CD is Z for code 0 in both, S when each copies its probe, else O.
func summarizeEcho(a, b *echoReply) string {
	if a == nil && b == nil {
		return ""
	}
	r := a
	if r == nil {
		r = b
	}
	s := fmt.Sprintf("TG=%d", initialTTL(r.ttl))
	if a != nil && b != nil {
		switch {
		case !a.df && !b.df:
			s += " DFI=N"
		case a.df && !b.df:
			s += " DFI=S"
		case a.df && b.df:
			s += " DFI=Y"
		default:
			s += " DFI=O"
		}
		switch {
		case a.code == 0 && b.code == 0:
			s += " CD=Z"
		case a.code == 9 && b.code == 0:
			s += " CD=S"
		default:
			s += " CD=O"
		}
	}
	return s
}
