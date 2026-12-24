package scan

import (
	"context"
	"encoding/binary"
	"net"
	"strings"
	"time"
)

// Stack fingerprinting: an independent evidence provider for guessOS. It
// follows the idea behind Nmap's TCP/IP fingerprinting (option order, window,
// TTL, IP ID and ISN behaviour) with our own small signature set; Nmap's
// database is not used. Tiers, strongest first:
//
//	raw      several crafted SYNs (elevated Unix)         syn_probe.go
//	capture  one sniffed kernel SYN-ACK (elevated Windows) syn_probe_windows.go
//	tcpinfo  peer options from a plain connect (Linux)     stackfp_linux.go

const wStack = 65 // structural stack signature (option order + TTL agree)

// synReply is one parsed SYN-ACK.
type synReply struct {
	at     time.Time
	ttl    uint8
	df     bool
	id     uint16
	seq    uint32
	win    uint16
	opts   string
	tsval  uint32
	hasTS  bool
	dstPrt uint16
}

// parseSYNReply decodes a raw IPv4 packet that is a SYN-ACK from target whose
// destination port satisfies portOK.
func parseSYNReply(buf []byte, target net.IP, portOK func(uint16) bool) (synReply, bool) {
	if len(buf) < 40 {
		return synReply{}, false
	}
	ihl := int(buf[0]&0x0F) * 4
	if ihl < 20 || len(buf) < ihl+20 || buf[9] != 6 || !net.IP(buf[12:16]).Equal(target) {
		return synReply{}, false
	}
	tcp := buf[ihl:]
	dst := binary.BigEndian.Uint16(tcp[2:4])
	if !portOK(dst) || tcp[13]&0x12 != 0x12 {
		return synReply{}, false
	}
	r := synReply{
		at:     time.Now(),
		ttl:    buf[8],
		df:     buf[6]&0x40 != 0,
		id:     binary.BigEndian.Uint16(buf[4:6]),
		seq:    binary.BigEndian.Uint32(tcp[4:8]),
		win:    binary.BigEndian.Uint16(tcp[14:16]),
		dstPrt: dst,
	}
	if off := int(tcp[12]>>4) * 4; off >= 20 && ihl+off <= len(buf) {
		r.opts = parseTCPOpts(tcp[20:off])
		r.tsval, r.hasTS = tsvalOf(tcp[20:off])
	}
	return r, true
}

// tsvalOf returns the TCP timestamp TSval from raw option bytes.
func tsvalOf(opts []byte) (uint32, bool) {
	for i := 0; i < len(opts); {
		switch opts[i] {
		case 0:
			return 0, false
		case 1:
			i++
			continue
		}
		if i+1 >= len(opts) || opts[i+1] < 2 || i+int(opts[i+1]) > len(opts) {
			return 0, false
		}
		if opts[i] == 8 && opts[i+1] == 10 {
			return binary.BigEndian.Uint32(opts[i+2 : i+6]), true
		}
		i += int(opts[i+1])
	}
	return 0, false
}

// analyzeReplies reduces replies (in arrival order) to a SYNProbeInfo. The
// first reply supplies window, options, TTL and DF; the series supplies IP ID,
// ISN and timestamp-clock behaviour.
func analyzeReplies(rs []synReply, tier string) SYNProbeInfo {
	if len(rs) == 0 {
		return SYNProbeInfo{}
	}
	f := rs[0]
	info := SYNProbeInfo{
		WindowSize: f.win, Options: f.opts, Tier: tier, TTL: f.ttl, DF: f.df,
		Samples: uint8(len(rs)),
	}
	ids := make([]uint16, len(rs))
	seqs := make([]uint32, len(rs))
	for i, r := range rs {
		ids[i], seqs[i] = r.id, r.seq
	}
	info.IPID = classifyIPID(ids)
	info.ISN = classifyISN(seqs)
	info.TSHz = tsRate(rs)
	return info
}

// classifyIPID labels the IP ID sequence of successive replies from one host.
func classifyIPID(ids []uint16) string {
	if len(ids) < 2 {
		return ""
	}
	zero, same := true, true
	for _, v := range ids {
		zero = zero && v == 0
		same = same && v == ids[0]
	}
	switch {
	case zero:
		return "zero"
	case same:
		return "const"
	case len(ids) < 3:
		return ""
	}
	for i := 1; i < len(ids); i++ {
		if d := ids[i] - ids[i-1]; d == 0 || d > 1000 { // uint16 wraparound
			return "random"
		}
	}
	return "incr"
}

// classifyISN labels the initial sequence numbers of successive replies.
func classifyISN(seqs []uint32) string {
	if len(seqs) < 3 {
		return ""
	}
	same := true
	for _, v := range seqs {
		same = same && v == seqs[0]
	}
	if same {
		return "const"
	}
	for i := 1; i < len(seqs); i++ {
		if d := seqs[i] - seqs[i-1]; d == 0 || d > 1<<24 {
			return "random"
		}
	}
	return "incr"
}

// tsRate estimates the remote timestamp clock in Hz from the first and last
// replies that carry one; 0 when unmeasurable.
func tsRate(rs []synReply) uint16 {
	var a, b *synReply
	for i := range rs {
		if rs[i].hasTS {
			if a == nil {
				a = &rs[i]
			}
			b = &rs[i]
		}
	}
	if a == nil || a == b {
		return 0
	}
	dt := b.at.Sub(a.at).Seconds()
	if dt < 0.05 {
		return 0
	}
	hz := float64(b.tsval-a.tsval) / dt
	if hz < 1 || hz > 65535 {
		return 0
	}
	return uint16(hz + 0.5)
}

// initialTTL rounds an observed TTL up to the common initial values.
func initialTTL(ttl uint8) uint8 {
	switch {
	case ttl == 0:
		return 0
	case ttl <= 32:
		return 32
	case ttl <= 64:
		return 64
	case ttl <= 128:
		return 128
	}
	return 255
}

// stackKinds reduces an options string to its option kinds in order, e.g.
// "MSS(1460) SACK TS NOP WScale(7)" -> "MSS SACK TS NOP WScale".
func stackKinds(opts string) string {
	f := strings.Fields(opts)
	for i, t := range f {
		if j := strings.IndexByte(t, '('); j > 0 {
			f[i] = t[:j]
		}
	}
	return strings.Join(f, " ")
}

// stackVotes casts OS votes from a stack fingerprint.
func stackVotes(syn SYNProbeInfo, vote func(OSHint, int)) {
	if syn.WindowSize == 0 {
		return
	}
	init := initialTTL(syn.TTL)

	switch kinds := stackKinds(syn.Options); {
	case kinds == "MSS SACK TS NOP WScale" || kinds == "MSS SACK NOP WScale":
		if init != 128 && init != 255 {
			w := wStack
			if syn.IPID == "zero" {
				w += 5 // modern Linux sends IP ID 0 on DF segments
			}
			vote(OSLinux, w)
		}
	case kinds == "MSS NOP WScale NOP NOP SACK" || kinds == "MSS NOP NOP SACK":
		w := wStack
		if init == 64 {
			w = wStack - 20 // Windows initial TTL is 128
		} else if syn.IPID == "incr" {
			w += 5
		}
		vote(OSWindows, w)
	case kinds == "MSS NOP WScale NOP NOP TS SACK":
		if init != 128 {
			w := wStack - 5
			if syn.IPID == "random" {
				w += 5
			}
			vote(OSMacOS, w)
		}
	case kinds == "" && syn.Tier == "tcpinfo":
		// Option order is not visible through TCP_INFO: flags and window only.
		switch {
		case syn.SACK && !syn.TS && syn.WScale == 8:
			vote(OSWindows, wStackWeak)
		case syn.SACK && syn.TS && syn.WScale == 7 && syn.WindowSize != 65535:
			vote(OSLinux, wStackWeak)
		case syn.SACK && syn.TS && syn.WindowSize == 65535 && syn.WScale >= 0 && syn.WScale < 7:
			vote(OSMacOS, wStackWeak)
		}
	}

	// Initial-window heuristics that predate the structural rules.
	hasTS := strings.Contains(syn.Options, "TS")
	switch {
	case syn.WindowSize == 64240:
		vote(OSWindows, wSYN)
	case syn.WindowSize == 29200:
		vote(OSLinux, wSYN)
	case syn.WindowSize == 65535 && hasTS:
		vote(OSMacOS, wSYN)
	}
}

const wStackWeak = 45 // unordered tcpinfo flags + window

// probeStack gathers a stack fingerprint using the strongest tier available:
// raw/capture when elevated, otherwise the unprivileged TCP_INFO read.
func probeStack(ctx context.Context, ip net.IP, port int, timeout time.Duration) SYNProbeInfo {
	if info := probeSYN(ctx, ip, port, timeout); info.WindowSize > 0 {
		return info
	}
	return probeTCPInfo(ctx, ip, port, timeout)
}

// TCP_INFO option flags (TCPI_OPT_*).
const (
	tcpiOptTimestamps = 1
	tcpiOptSACK       = 2
	tcpiOptWScale     = 4
)

// tcpInfoToProbe converts decoded TCP_INFO fields to a fingerprint.
func tcpInfoToProbe(options uint8, mss, wnd uint32, wscale uint8) SYNProbeInfo {
	info := SYNProbeInfo{
		WindowSize: uint16(wnd), Tier: "tcpinfo", Samples: 1, WScale: -1,
		MSS: uint16(mss), SACK: options&tcpiOptSACK != 0, TS: options&tcpiOptTimestamps != 0,
	}
	if options&tcpiOptWScale != 0 {
		info.WScale = int8(wscale)
	}
	return info
}
