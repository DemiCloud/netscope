//go:build linux || freebsd

package scan

import (
	"context"
	"encoding/binary"
	"math/rand"
	"net"
	"syscall"
	"time"
	"unsafe"
)

// probeSYN6 is probeSYN over IPv6: a raw AF_INET6 TCP socket on which the
// kernel builds the IPv6 header and (IPV6_CHECKSUM) the TCP checksum. Replies
// arrive without an IPv6 header, so the hop limit comes from an
// IPV6_HOPLIMIT control message. IPv6 has no IP ID and no DF bit, so those
// fingerprint fields stay empty.
func probeSYN6(ctx context.Context, ip net.IP, port int, timeout time.Duration) SYNProbeInfo {
	ip16 := ip.To16()
	if ip16 == nil || ip.To4() != nil {
		return SYNProbeInfo{}
	}
	fd, err := syscall.Socket(syscall.AF_INET6, syscall.SOCK_RAW, syscall.IPPROTO_TCP)
	if err != nil {
		return SYNProbeInfo{}
	}
	defer syscall.Close(fd)
	if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, syscall.IPV6_CHECKSUM, 16); err != nil {
		return SYNProbeInfo{}
	}
	if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, syscall.IPV6_RECVHOPLIMIT, 1); err != nil {
		return SYNProbeInfo{}
	}

	base := uint16(49152 + rand.Intn(16383-synSamples))
	var dst syscall.SockaddrInet6 // raw sockets take the protocol, not a port: leave 0
	copy(dst.Addr[:], ip16)
	portOK := func(p uint16) bool { return p >= base && p < base+synSamples }

	var replies []synReply
	buf := make([]byte, 1500)
	oob := make([]byte, 64)
	recvFor := func(d time.Duration) {
		deadline := time.Now().Add(d)
		for len(replies) < synSamples && ctx.Err() == nil {
			left := time.Until(deadline)
			if left <= 0 {
				return
			}
			tv := syscall.NsecToTimeval(left.Nanoseconds())
			_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
			n, oobn, _, from, err := syscall.Recvmsg(fd, buf, oob, 0)
			if err != nil {
				return
			}
			sa, ok := from.(*syscall.SockaddrInet6)
			if !ok || !net.IP(sa.Addr[:]).Equal(ip16) {
				continue
			}
			r, ok := parseSYNReply6(buf[:n], hopLimitOf(oob[:oobn]), portOK)
			if !ok {
				continue
			}
			r.probe = uint8(r.dstPrt-base) + 1
			replies = append(replies, r)
		}
	}

	for i := 0; i < synSamples && ctx.Err() == nil; i++ {
		seg := buildSYNSegment(base+uint16(i), uint16(port), rand.Uint32(), i)
		if err := syscall.Sendto(fd, seg, 0, &dst); err != nil {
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
	if len(replies) == 0 {
		recvFor(timeout)
	} else {
		recvFor(3 * synGap)
	}
	info := analyzeReplies(replies, "raw")
	info.IPID, info.DF = "", false // no IP ID or DF bit in IPv6
	return info
}

// hopLimitOf returns the IPV6_HOPLIMIT value from received control messages.
func hopLimitOf(oob []byte) uint8 {
	msgs, err := syscall.ParseSocketControlMessage(oob)
	if err != nil {
		return 0
	}
	for _, m := range msgs {
		if m.Header.Level == syscall.IPPROTO_IPV6 && m.Header.Type == syscall.IPV6_HOPLIMIT && len(m.Data) >= 4 {
			return uint8(*(*int32)(unsafe.Pointer(&m.Data[0])))
		}
	}
	return 0
}

// buildSYNSegment crafts the bare TCP SYN segment (checksum left to the
// kernel) carrying the options and window of synVariants[variant].
func buildSYNSegment(srcPort, dstPort uint16, seqNum uint32, variant int) []byte {
	v := synVariants[variant]
	tcp := make([]byte, 20+len(v.opts))
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	binary.BigEndian.PutUint32(tcp[4:8], seqNum)
	tcp[12] = byte((20+len(v.opts))/4) << 4
	tcp[13] = 0x02 // SYN
	binary.BigEndian.PutUint16(tcp[14:16], v.win)
	copy(tcp[20:], v.opts)
	return tcp
}
