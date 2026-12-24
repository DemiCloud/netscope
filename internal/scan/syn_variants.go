package scan

import (
	"encoding/binary"
	"strconv"
	"strings"
)

// SYN probe variants. Like Nmap's SEQ/OPS/WIN probes, each of the six SYNs
// offers different options and a different window, because how a stack
// answers each (which options it echoes, in what order, with which window)
// tells stacks apart far better than six identical probes. Variant 0 is the
// baseline that stackRules are written against; the rest are recorded in
// SYNProbeInfo.Variants.

// synVariantCount is the number of probe SYNs, one per variant.
const synVariantCount = 6

// synVariant is the TCP option block and window of one probe SYN.
type synVariant struct {
	win  uint16
	opts []byte // a multiple of four bytes
}

// Option builders; the timestamp always carries TSval 0xFFFFFFFF, TSecr 0.
func optMSS(v uint16) []byte {
	b := []byte{2, 4, 0, 0}
	binary.BigEndian.PutUint16(b[2:], v)
	return b
}
func optWS(v byte) []byte { return []byte{3, 3, v} }
func optSACK() []byte     { return []byte{4, 2} }
func optNOP() []byte      { return []byte{1} }
func optEOL() []byte      { return []byte{0} }
func optTS() []byte       { return []byte{8, 10, 0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0} }
func cat(p ...[]byte) []byte {
	var out []byte
	for _, b := range p {
		out = append(out, b...)
	}
	return out
}

var synVariants = [synVariantCount]synVariant{
	{65535, cat(optMSS(1460), optSACK(), optTS(), optNOP(), optWS(7))},
	{63, cat(optMSS(1400), optWS(0), optSACK(), optTS(), optEOL())},
	{4, cat(optTS(), optNOP(), optNOP(), optWS(5), optNOP(), optMSS(640))},
	{4, cat(optSACK(), optTS(), optWS(10), optEOL())},
	{16, cat(optMSS(536), optSACK(), optTS(), optWS(10), optEOL())},
	{512, cat(optMSS(265), optSACK(), optTS())},
}

// variantSummary renders, for each probe in order, the option kinds and window
// of the SYN-ACK it drew, or "-" when none came: "MSS SACK TS NOP WScale@65535 | -".
func variantSummary(rs []synReply) string {
	var parts [synVariantCount]string
	for i := range parts {
		parts[i] = "-"
	}
	seen := false
	for _, r := range rs {
		if r.probe == 0 || int(r.probe) > synVariantCount || parts[r.probe-1] != "-" {
			continue
		}
		parts[r.probe-1] = stackKinds(r.opts) + "@" + strconv.Itoa(int(r.win))
		seen = true
	}
	if !seen {
		return ""
	}
	return strings.Join(parts[:], " | ")
}
