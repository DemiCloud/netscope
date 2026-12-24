package scan

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

// Pure request builders and response parsers for the three protocol-aware UDP
// probes (DNS 53, NTP 123, TFTP 69). No I/O happens here; see udp_probes.go.

// ---------------------------------------------------------------------------
// DNS

// dnsUDPReply is what a DNS response tells us about the responder.
type dnsUDPReply struct {
	RecursionAvailable bool
	RCode              uint8
	Answers            int
}

// buildDNSQuery returns a standard query (opcode 0, RD set) for an A record.
func buildDNSQuery(id uint16, name string) ([]byte, error) {
	if !strings.HasSuffix(name, ".") {
		name += "."
	}
	n, err := dnsmessage.NewName(name)
	if err != nil {
		return nil, err
	}
	m := dnsmessage.Message{
		Header: dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions: []dnsmessage.Question{{
			Name: n, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET,
		}},
	}
	return m.Pack()
}

// parseDNSResponse validates buf as a DNS response to the query with the given
// ID: it must be a response (QR set), opcode 0, carry the same ID, and parse.
func parseDNSResponse(buf []byte, id uint16) (dnsUDPReply, error) {
	var p dnsmessage.Parser
	h, err := p.Start(buf)
	if err != nil {
		return dnsUDPReply{}, fmt.Errorf("dns: %w", err)
	}
	if !h.Response {
		return dnsUDPReply{}, errors.New("dns: not a response")
	}
	if h.ID != id {
		return dnsUDPReply{}, errors.New("dns: transaction ID mismatch")
	}
	if h.OpCode != 0 {
		return dnsUDPReply{}, errors.New("dns: unexpected opcode")
	}
	r := dnsUDPReply{RecursionAvailable: h.RecursionAvailable, RCode: uint8(h.RCode)}
	if err := p.SkipAllQuestions(); err != nil {
		return dnsUDPReply{}, fmt.Errorf("dns: %w", err)
	}
	for {
		_, err := p.AnswerHeader()
		if err == dnsmessage.ErrSectionDone {
			break
		}
		if err != nil {
			return dnsUDPReply{}, fmt.Errorf("dns: %w", err)
		}
		if err := p.SkipAnswer(); err != nil {
			return dnsUDPReply{}, fmt.Errorf("dns: %w", err)
		}
		r.Answers++
	}
	return r, nil
}

// ---------------------------------------------------------------------------
// NTP

const ntpPacketLen = 48

// ntpReply is the identity data from an NTP server response.
type ntpReply struct {
	Version  int
	Stratum  int
	RefID    string // dotted IPv4 (stratum >= 2), ASCII source (stratum 1) or kiss code (stratum 0)
	LeapInd  int
	Poll     int8
	KissCode bool
}

// buildNTPRequest returns a 48-byte mode-3 (client) request, version 4. The
// transmit timestamp is random so the server's origin-timestamp echo can be
// used to match the response. This is never a mode-7 (monlist) request.
func buildNTPRequest() (pkt []byte, xmit [8]byte, err error) {
	pkt = make([]byte, ntpPacketLen)
	pkt[0] = 0<<6 | 4<<3 | 3 // LI=0, VN=4, Mode=3
	if _, err = rand.Read(xmit[:]); err != nil {
		return nil, xmit, err
	}
	copy(pkt[40:48], xmit[:])
	return pkt, xmit, nil
}

// parseNTPResponse validates buf as a server (mode 4) reply whose origin
// timestamp echoes xmit, and extracts version, stratum and reference ID.
func parseNTPResponse(buf []byte, xmit [8]byte) (ntpReply, error) {
	if len(buf) < ntpPacketLen {
		return ntpReply{}, errors.New("ntp: short packet")
	}
	mode := int(buf[0] & 7)
	if mode != 4 {
		return ntpReply{}, fmt.Errorf("ntp: unexpected mode %d", mode)
	}
	vn := int(buf[0] >> 3 & 7)
	if vn < 1 || vn > 4 {
		return ntpReply{}, fmt.Errorf("ntp: unexpected version %d", vn)
	}
	if string(buf[24:32]) != string(xmit[:]) {
		return ntpReply{}, errors.New("ntp: origin timestamp mismatch")
	}
	r := ntpReply{Version: vn, Stratum: int(buf[1]), LeapInd: int(buf[0] >> 6), Poll: int8(buf[2])}
	ref := buf[12:16]
	switch {
	case r.Stratum == 0:
		r.KissCode = true
		r.RefID = ntpASCII(ref)
	case r.Stratum == 1:
		r.RefID = ntpASCII(ref)
	case r.Stratum <= 15:
		r.RefID = fmt.Sprintf("%d.%d.%d.%d", ref[0], ref[1], ref[2], ref[3])
	default:
		return ntpReply{}, fmt.Errorf("ntp: invalid stratum %d", r.Stratum)
	}
	return r, nil
}

// ntpASCII renders a 4-byte reference ID as text, dropping NUL padding and
// replacing non-printable bytes.
func ntpASCII(b []byte) string {
	var sb strings.Builder
	for _, c := range b {
		switch {
		case c == 0:
		case c >= 0x20 && c < 0x7f:
			sb.WriteByte(c)
		default:
			sb.WriteByte('?')
		}
	}
	return sb.String()
}

// ---------------------------------------------------------------------------
// TFTP

const (
	tftpOpRRQ   = 1
	tftpOpData  = 3
	tftpOpError = 5
)

// tftpReply classifies a TFTP response to a read request.
type tftpReply struct {
	Opcode  uint16
	ErrCode uint16 // valid when Opcode == tftpOpError
	ErrMsg  string
	Block   uint16 // valid when Opcode == tftpOpData
}

// buildTFTPRRQ returns an octet-mode read request for filename (RFC 1350).
func buildTFTPRRQ(filename string) []byte {
	b := make([]byte, 0, 4+len(filename)+len("octet"))
	b = binary.BigEndian.AppendUint16(b, tftpOpRRQ)
	b = append(b, filename...)
	b = append(b, 0)
	b = append(b, "octet"...)
	return append(b, 0)
}

// buildTFTPError returns an ERROR packet (code 0, "probe") used to tell a
// server that sent DATA to stop retransmitting.
func buildTFTPError() []byte {
	b := binary.BigEndian.AppendUint16(nil, tftpOpError)
	b = binary.BigEndian.AppendUint16(b, 0)
	b = append(b, "probe"...)
	return append(b, 0)
}

// randomTFTPName returns a random-looking name that will not exist on a server.
func randomTFTPName() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return fmt.Sprintf("ns-%x.bin", b), nil
}

// parseTFTPResponse decodes an ERROR (5) or DATA (3) packet. Other opcodes are
// rejected: a plain probe must only see one of those two.
func parseTFTPResponse(buf []byte) (tftpReply, error) {
	if len(buf) < 4 {
		return tftpReply{}, errors.New("tftp: short packet")
	}
	r := tftpReply{Opcode: binary.BigEndian.Uint16(buf[:2])}
	switch r.Opcode {
	case tftpOpError:
		r.ErrCode = binary.BigEndian.Uint16(buf[2:4])
		msg := buf[4:]
		if i := indexByte(msg, 0); i >= 0 {
			msg = msg[:i]
		}
		r.ErrMsg = ntpASCII(msg)
		if len(r.ErrMsg) > 80 {
			r.ErrMsg = r.ErrMsg[:80]
		}
	case tftpOpData:
		r.Block = binary.BigEndian.Uint16(buf[2:4])
	default:
		return tftpReply{}, fmt.Errorf("tftp: unexpected opcode %d", r.Opcode)
	}
	return r, nil
}

func indexByte(b []byte, c byte) int {
	for i, x := range b {
		if x == c {
			return i
		}
	}
	return -1
}
