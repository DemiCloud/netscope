//go:build !windows

package scan

import (
	"context"
	"encoding/binary"
	"math/rand"
	"net"
	"syscall"
	"time"
)

// Raw probe tuning: synSamples SYNs gap apart give the IP ID, ISN and
// timestamp-clock series that a single reply cannot.
const (
	synSamples = 6
	synGap     = 100 * time.Millisecond
)

// probeSYN sends synSamples raw TCP SYNs to ip:port from distinct source
// ports, collects the SYN-ACKs and returns the analysed fingerprint (tier
// "raw"). Requires CAP_NET_RAW or root; degrades to an empty SYNProbeInfo on
// permission error, timeout, or non-IPv4 address.
//
// The kernel RSTs each half-open connection because nothing listens on our
// source ports; this is expected and harmless.
func probeSYN(ctx context.Context, ip net.IP, port int, timeout time.Duration) SYNProbeInfo {
	ip4 := ip.To4()
	if ip4 == nil {
		return SYNProbeInfo{}
	}

	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_TCP)
	if err != nil {
		return SYNProbeInfo{}
	}
	defer syscall.Close(fd)

	if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_HDRINCL, 1); err != nil {
		return SYNProbeInfo{}
	}

	base := uint16(49152 + rand.Intn(16383-synSamples))
	localIP := localIPFor(ip4)
	dst := syscall.SockaddrInet4{Port: port}
	copy(dst.Addr[:], ip4)
	portOK := func(p uint16) bool { return p >= base && p < base+synSamples }

	var replies []synReply
	buf := make([]byte, 1500)
	recvFor := func(d time.Duration) {
		deadline := time.Now().Add(d)
		for len(replies) < synSamples && ctx.Err() == nil {
			left := time.Until(deadline)
			if left <= 0 {
				return
			}
			tv := syscall.NsecToTimeval(left.Nanoseconds())
			_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
			n, _, err := syscall.Recvfrom(fd, buf, 0)
			if err != nil {
				return // SO_RCVTIMEO expired or other error
			}
			if r, ok := parseSYNReply(buf[:n], ip4, portOK); ok {
				replies = append(replies, r)
			}
		}
	}

	for i := 0; i < synSamples && ctx.Err() == nil; i++ {
		pkt := buildSYNPacket(localIP, ip4, base+uint16(i), uint16(port), rand.Uint32())
		if err := syscall.Sendto(fd, pkt, 0, &dst); err != nil {
			if i == 0 {
				return SYNProbeInfo{}
			}
			break
		}
		recvFor(synGap)
		if i == 0 && len(replies) == 0 && timeout < synGap {
			break
		}
	}
	// Late replies: the full timeout if the host has been silent, else a short grace.
	if len(replies) == 0 {
		recvFor(timeout)
	} else {
		recvFor(3 * synGap)
	}
	return analyzeReplies(replies, "raw")
}

// buildSYNPacket crafts a 60-byte IPv4/TCP SYN packet with options.
// Options: MSS(1460) SACK-permitted Timestamp NOP WScale(7) — 20 bytes.
func buildSYNPacket(srcIP, dstIP net.IP, srcPort, dstPort uint16, seqNum uint32) []byte {
	pkt := make([]byte, 60) // 20 IP + 20 TCP + 20 opts

	// --- IP header ---
	pkt[0] = 0x45 // version=4, IHL=5
	// [1] DSCP/ECN = 0
	binary.BigEndian.PutUint16(pkt[2:4], 60)
	binary.BigEndian.PutUint16(pkt[4:6], uint16(rand.Uint32()))
	pkt[6] = 0x40 // DF bit set
	pkt[8] = 64   // TTL
	pkt[9] = 6    // Protocol TCP
	// [10:12] checksum computed below
	copy(pkt[12:16], srcIP.To4())
	copy(pkt[16:20], dstIP.To4())

	// --- TCP header at offset 20 ---
	tcp := pkt[20:]
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	binary.BigEndian.PutUint32(tcp[4:8], seqNum)
	// [8:12] ack = 0
	tcp[12] = 0xA0                                // data offset = 10 (40 bytes total TCP)
	tcp[13] = 0x02                                // SYN
	binary.BigEndian.PutUint16(tcp[14:16], 65535) // window
	// [16:18] checksum computed below
	// [18:20] urgent = 0

	// --- TCP options (20 bytes) ---
	opts := tcp[20:]
	// MSS 1460: kind=2 len=4
	opts[0], opts[1], opts[2], opts[3] = 2, 4, 0x05, 0xB4
	// SACK permitted: kind=4 len=2
	opts[4], opts[5] = 4, 2
	// Timestamp: kind=8 len=10, TSval=0xFFFFFFFF, TSecr=0
	opts[6], opts[7] = 8, 10
	binary.BigEndian.PutUint32(opts[8:12], 0xFFFFFFFF)
	// opts[12:16] = 0 (TSecr)
	// NOP
	opts[16] = 1
	// Window Scale: kind=3 len=3 value=7
	opts[17], opts[18], opts[19] = 3, 3, 7

	// Checksums
	binary.BigEndian.PutUint16(pkt[10:12], internetChecksum(pkt[:20]))
	binary.BigEndian.PutUint16(tcp[16:18], tcpChecksum(srcIP.To4(), dstIP.To4(), tcp[:40]))

	return pkt
}
