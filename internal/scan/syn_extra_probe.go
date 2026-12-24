//go:build !windows

package scan

import (
	"context"
	"math/rand"
	"net"
	"syscall"
	"time"
)

// extraWait bounds how long the closed-port, ECN and echo probes wait for
// answers; silence is itself a result (R=N).
const extraWait = 600 * time.Millisecond

// extraInfo carries the optional stack tests into SYNProbeInfo.
type extraInfo struct {
	ECN, Closed, Echo string
}

// probeExtras runs the ECN probe against the open port and the T5-T7 style
// probes against a presumed-closed high port, then two ICMP echo probes. It
// needs the same raw-socket privilege as probeSYN and returns zero values
// without it.
func probeExtras(ctx context.Context, ip4 net.IP, openPort int) extraInfo {
	var out extraInfo
	out.ECN, out.Closed = probeTCPExtras(ctx, ip4, openPort)
	if ctx.Err() == nil {
		out.Echo = probeEcho(ctx, ip4)
	}
	return out
}

func probeTCPExtras(ctx context.Context, ip4 net.IP, openPort int) (ecn, closed string) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_TCP)
	if err != nil {
		return "", ""
	}
	defer syscall.Close(fd)
	if syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_HDRINCL, 1) != nil {
		return "", ""
	}

	localIP := localIPFor(ip4)
	base := uint16(40000 + rand.Intn(20000))
	closedPort := uint16(20000 + rand.Intn(20000))
	if int(closedPort) == openPort {
		closedPort++
	}
	seq, ack := rand.Uint32(), rand.Uint32()

	// Source ports base..base+3: ECN, T5, T6, T7.
	probes := []tcpProbe{
		{base, uint16(openPort), seq, 0, tcpSYN | tcpECE | tcpCWR, 65535, synVariants[0].opts, true},
		{base + 1, closedPort, seq, 0, tcpSYN, 31337, synVariants[3].opts, false},
		{base + 2, closedPort, seq, ack, tcpACK, 1024, nil, true},
		{base + 3, closedPort, seq, ack, tcpFIN | tcpPSH | tcpURG, 256, nil, false},
	}
	for _, p := range probes {
		dst := syscall.SockaddrInet4{Port: int(p.dstPort)}
		copy(dst.Addr[:], ip4)
		if syscall.Sendto(fd, buildTCPPacket(localIP, ip4, p, uint16(rand.Uint32())), 0, &dst) != nil {
			return "", ""
		}
	}

	var got [4]*tcpReply
	portOK := func(p uint16) bool { return p >= base && p < base+4 }
	buf := make([]byte, 1500)
	deadline := time.Now().Add(extraWait)
	for ctx.Err() == nil && (got[0] == nil || got[1] == nil || got[2] == nil || got[3] == nil) {
		left := time.Until(deadline)
		if left <= 0 {
			break
		}
		tv := syscall.NsecToTimeval(left.Nanoseconds())
		_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			break
		}
		r, ok := parseTCPReply(buf[:n], ip4, portOK)
		if !ok {
			continue
		}
		// A reply from the open port answers the ECN probe; one from the
		// closed port answers the probe whose source port it targets.
		if i := int(r.dstPort - base); got[i] == nil && r.srcPort == probes[i].dstPort {
			rc := r
			got[i] = &rc
		}
	}

	ecn = summarizeECN(got[0])
	rel := func(i int) string {
		if got[i] == nil {
			return ""
		}
		if i == 2 {
			return "S=" + seqRel(got[i].seq, ack)
		}
		return "A=" + ackRel(got[i].ack, seq)
	}
	closed = summarizeClosed("T5", got[1], rel(1)) + " " +
		summarizeClosed("T6", got[2], rel(2)) + " " +
		summarizeClosed("T7", got[3], rel(3))
	return ecn, closed
}

func probeEcho(ctx context.Context, ip4 net.IP) string {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_ICMP)
	if err != nil {
		return ""
	}
	defer syscall.Close(fd)
	if syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_HDRINCL, 1) != nil {
		return ""
	}
	localIP := localIPFor(ip4)
	id := uint16(rand.Uint32())
	dst := syscall.SockaddrInet4{}
	copy(dst.Addr[:], ip4)
	sends := []struct {
		df        bool
		tos, code byte
		data      int
	}{{true, 0, 9, 120}, {false, 4, 0, 150}}
	for i, s := range sends {
		if syscall.Sendto(fd, buildEchoPacket(localIP, ip4, id, uint16(i), s.df, s.tos, s.code, s.data), 0, &dst) != nil {
			return ""
		}
	}
	var got [2]*echoReply
	buf := make([]byte, 1500)
	deadline := time.Now().Add(extraWait)
	for ctx.Err() == nil && (got[0] == nil || got[1] == nil) {
		left := time.Until(deadline)
		if left <= 0 {
			break
		}
		tv := syscall.NsecToTimeval(left.Nanoseconds())
		_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			break
		}
		if r, ok := parseEchoReply(buf[:n], ip4, id); ok && int(r.seq) < 2 && got[r.seq] == nil {
			rc := r
			got[r.seq] = &rc
		}
	}
	return summarizeEcho(got[0], got[1])
}
