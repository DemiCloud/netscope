//go:build linux

package scan

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
)

var errNoPingSock = errors.New("unprivileged ICMP sockets unavailable")

// newTraceProber prefers an unprivileged ICMP "ping" socket (allowed by
// net.ipv4.ping_group_range, most distributions' default) and falls back to a
// raw socket, which needs root.
func newTraceProber() traceProber {
	return func(ctx context.Context, dst net.IP, ttl int, timeout time.Duration) (net.IP, time.Duration, bool, error) {
		from, rtt, reached, err := pingSockProbe(ctx, dst, ttl, timeout)
		if errors.Is(err, errNoPingSock) {
			return rawTraceProbe(ctx, dst, ttl, timeout)
		}
		return from, rtt, reached, err
	}
}

// pingSockProbe sends one TTL-limited echo over a SOCK_DGRAM ICMP socket. The
// kernel delivers echo replies through the socket and time-exceeded or
// unreachable errors through its error queue (IP_RECVERR), with the router's
// address as the offender.
func pingSockProbe(ctx context.Context, dst net.IP, ttl int, timeout time.Duration) (net.IP, time.Duration, bool, error) {
	ip4 := dst.To4()
	if ip4 == nil {
		return pingSockProbe6(ctx, dst, ttl, timeout)
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, unix.IPPROTO_ICMP)
	if err != nil {
		return nil, 0, false, errNoPingSock
	}
	defer unix.Close(fd)
	if err := unix.SetsockoptInt(fd, unix.SOL_IP, unix.IP_TTL, ttl); err != nil {
		return nil, 0, false, err
	}
	if err := unix.SetsockoptInt(fd, unix.SOL_IP, unix.IP_RECVERR, 1); err != nil {
		return nil, 0, false, err
	}

	// The kernel replaces the identifier with the socket's own.
	b, err := (&icmp.Message{
		Type: ipv4.ICMPTypeEcho,
		Body: &icmp.Echo{ID: os.Getpid() & 0xffff, Seq: ttl, Data: []byte("netscope")},
	}).Marshal(nil)
	if err != nil {
		return nil, 0, false, err
	}
	sa := &unix.SockaddrInet4{}
	copy(sa.Addr[:], ip4)

	deadline := time.Now().Add(timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	start := time.Now()
	if err := unix.Sendto(fd, b, 0, sa); err != nil {
		return nil, 0, false, nil // no route, filtered locally: unanswered
	}

	rb := make([]byte, 1500)
	oob := make([]byte, 512)
	for ctx.Err() == nil {
		left := time.Until(deadline)
		if left <= 0 {
			return nil, 0, false, nil
		}
		fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		n, err := unix.Poll(fds, int(left/time.Millisecond)+1)
		if err == unix.EINTR {
			continue
		}
		if err != nil || n == 0 {
			return nil, 0, false, nil
		}
		if fds[0].Revents&unix.POLLERR != 0 {
			_, oobn, _, _, err := unix.Recvmsg(fd, rb, oob, unix.MSG_ERRQUEUE|unix.MSG_DONTWAIT)
			if err != nil {
				continue
			}
			if from, reached, ok := parseRecvErr(oob[:oobn]); ok {
				return from, time.Since(start), reached, nil
			}
			continue
		}
		if fds[0].Revents&unix.POLLIN != 0 {
			_, peer, err := unix.Recvfrom(fd, rb, unix.MSG_DONTWAIT)
			if err != nil {
				continue
			}
			if p4, ok := peer.(*unix.SockaddrInet4); ok {
				return net.IP(p4.Addr[:]).To4(), time.Since(start), true, nil
			}
		}
	}
	return nil, 0, false, nil
}

// parseRecvErr extracts the offending router from an IP_RECVERR control
// message: struct sock_extended_err (16 bytes) followed by the offender's
// sockaddr_in. ok is false for errors that are not ICMP time-exceeded or
// unreachable.
func parseRecvErr(oob []byte) (from net.IP, reached, ok bool) {
	scms, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return nil, false, false
	}
	for _, m := range scms {
		if m.Header.Level != unix.SOL_IP || m.Header.Type != unix.IP_RECVERR || len(m.Data) < 16+8 {
			continue
		}
		origin, typ := m.Data[4], m.Data[5]
		if origin != unix.SO_EE_ORIGIN_ICMP {
			continue
		}
		off := m.Data[16:]
		if binary.NativeEndian.Uint16(off) != unix.AF_INET {
			continue
		}
		ip := net.IPv4(off[4], off[5], off[6], off[7])
		switch typ {
		case uint8(ipv4.ICMPTypeTimeExceeded):
			return ip, false, true
		case uint8(ipv4.ICMPTypeDestinationUnreachable):
			return ip, true, true
		}
	}
	return nil, false, false
}

// pingSockProbe6 is pingSockProbe for an IPv6 target: the hop limit is set
// with IPV6_UNICAST_HOPS and errors come from the IPV6_RECVERR queue.
func pingSockProbe6(ctx context.Context, dst net.IP, ttl int, timeout time.Duration) (net.IP, time.Duration, bool, error) {
	ip6 := dst.To16()
	if ip6 == nil {
		return nil, 0, false, errTraceIPv4Only
	}
	fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, unix.IPPROTO_ICMPV6)
	if err != nil {
		return nil, 0, false, errNoPingSock
	}
	defer unix.Close(fd)
	if err := unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS, ttl); err != nil {
		return nil, 0, false, err
	}
	if err := unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_RECVERR, 1); err != nil {
		return nil, 0, false, err
	}
	b, err := (&icmp.Message{
		Type: ipv6.ICMPTypeEchoRequest,
		Body: &icmp.Echo{ID: os.Getpid() & 0xffff, Seq: ttl, Data: []byte("netscope")},
	}).Marshal(nil)
	if err != nil {
		return nil, 0, false, err
	}
	sa := &unix.SockaddrInet6{}
	copy(sa.Addr[:], ip6)

	deadline := time.Now().Add(timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	start := time.Now()
	if err := unix.Sendto(fd, b, 0, sa); err != nil {
		return nil, 0, false, nil
	}
	rb := make([]byte, 1500)
	oob := make([]byte, 512)
	for ctx.Err() == nil {
		left := time.Until(deadline)
		if left <= 0 {
			return nil, 0, false, nil
		}
		fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		n, err := unix.Poll(fds, int(left/time.Millisecond)+1)
		if err == unix.EINTR {
			continue
		}
		if err != nil || n == 0 {
			return nil, 0, false, nil
		}
		if fds[0].Revents&unix.POLLERR != 0 {
			_, oobn, _, _, err := unix.Recvmsg(fd, rb, oob, unix.MSG_ERRQUEUE|unix.MSG_DONTWAIT)
			if err != nil {
				continue
			}
			if from, reached, ok := parseRecvErr6(oob[:oobn]); ok {
				return from, time.Since(start), reached, nil
			}
			continue
		}
		if fds[0].Revents&unix.POLLIN != 0 {
			_, peer, err := unix.Recvfrom(fd, rb, unix.MSG_DONTWAIT)
			if err != nil {
				continue
			}
			if p6, ok := peer.(*unix.SockaddrInet6); ok {
				return net.IP(append([]byte(nil), p6.Addr[:]...)), time.Since(start), true, nil
			}
		}
	}
	return nil, 0, false, nil
}

// parseRecvErr6 is parseRecvErr for IPV6_RECVERR: sock_extended_err followed
// by the offender's sockaddr_in6 (family, port, flow info, 16-byte address).
func parseRecvErr6(oob []byte) (from net.IP, reached, ok bool) {
	scms, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return nil, false, false
	}
	for _, m := range scms {
		if m.Header.Level != unix.SOL_IPV6 || m.Header.Type != unix.IPV6_RECVERR || len(m.Data) < 16+24 {
			continue
		}
		origin, typ := m.Data[4], m.Data[5]
		if origin != unix.SO_EE_ORIGIN_ICMP6 {
			continue
		}
		off := m.Data[16:]
		if binary.NativeEndian.Uint16(off) != unix.AF_INET6 {
			continue
		}
		ip := net.IP(append([]byte(nil), off[8:24]...))
		switch typ {
		case uint8(ipv6.ICMPTypeTimeExceeded):
			return ip, false, true
		case uint8(ipv6.ICMPTypeDestinationUnreachable):
			return ip, true, true
		}
	}
	return nil, false, false
}
