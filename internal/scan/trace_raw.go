//go:build !windows

package scan

import (
	"context"
	"math/rand"
	"net"
	"os"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// rawTraceProbe sends one ICMP echo with the given TTL over a raw socket and
// waits for the matching echo reply, time-exceeded or unreachable. It needs
// root (or CAP_NET_RAW).
func rawTraceProbe(ctx context.Context, dst net.IP, ttl int, timeout time.Duration) (net.IP, time.Duration, bool, error) {
	if dst.To4() == nil {
		return rawTraceProbe6(ctx, dst, ttl, timeout)
	}
	conn, err := icmp.ListenPacket("ip4:icmp", "0.0.0.0")
	if err != nil {
		return nil, 0, false, ErrTracePrivilege
	}
	defer conn.Close()
	if err := conn.IPv4PacketConn().SetTTL(ttl); err != nil {
		return nil, 0, false, err
	}

	id := os.Getpid() & 0xffff
	seq := rand.Intn(0xfffe) + 1
	b, err := (&icmp.Message{
		Type: ipv4.ICMPTypeEcho,
		Body: &icmp.Echo{ID: id, Seq: seq, Data: []byte("netscope")},
	}).Marshal(nil)
	if err != nil {
		return nil, 0, false, err
	}

	deadline := time.Now().Add(timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)

	start := time.Now()
	if _, err := conn.WriteTo(b, &net.IPAddr{IP: dst}); err != nil {
		return nil, 0, false, nil
	}
	rb := make([]byte, 1500)
	for ctx.Err() == nil {
		n, peer, err := conn.ReadFrom(rb)
		if err != nil {
			return nil, 0, false, nil // timeout
		}
		from := peer.(*net.IPAddr).IP
		msg, err := icmp.ParseMessage(icmpv4Proto, rb[:n])
		if err != nil {
			continue
		}
		switch body := msg.Body.(type) {
		case *icmp.Echo:
			if msg.Type == ipv4.ICMPTypeEchoReply && body.ID == id && body.Seq == seq {
				return from, time.Since(start), true, nil
			}
		case *icmp.TimeExceeded:
			if quotedEchoMatches(body.Data, id, seq) {
				return from, time.Since(start), false, nil
			}
		case *icmp.DstUnreach:
			if quotedEchoMatches(body.Data, id, seq) {
				return from, time.Since(start), true, nil
			}
		}
	}
	return nil, 0, false, nil
}

// quotedEchoMatches reports whether an ICMP error's quoted datagram (the
// original IPv4 header plus at least 8 bytes) is our echo request.
func quotedEchoMatches(data []byte, id, seq int) bool {
	if len(data) < 20 {
		return false
	}
	ihl := int(data[0]&0x0f) * 4
	if data[9] != icmpv4Proto || len(data) < ihl+8 || data[ihl] != byte(ipv4.ICMPTypeEcho) {
		return false
	}
	return int(data[ihl+4])<<8|int(data[ihl+5]) == id && int(data[ihl+6])<<8|int(data[ihl+7]) == seq
}

// rawTraceProbe6 is rawTraceProbe for an IPv6 target: one ICMPv6 echo with the
// given hop limit over a raw socket (root or CAP_NET_RAW). The kernel fills in
// the ICMPv6 checksum.
func rawTraceProbe6(ctx context.Context, dst net.IP, ttl int, timeout time.Duration) (net.IP, time.Duration, bool, error) {
	conn, err := icmp.ListenPacket("ip6:ipv6-icmp", "::")
	if err != nil {
		return nil, 0, false, ErrTracePrivilege
	}
	defer conn.Close()
	if err := conn.IPv6PacketConn().SetHopLimit(ttl); err != nil {
		return nil, 0, false, err
	}
	id := os.Getpid() & 0xffff
	seq := rand.Intn(0xfffe) + 1
	b, err := (&icmp.Message{
		Type: ipv6.ICMPTypeEchoRequest,
		Body: &icmp.Echo{ID: id, Seq: seq, Data: []byte("netscope")},
	}).Marshal(nil)
	if err != nil {
		return nil, 0, false, err
	}
	deadline := time.Now().Add(timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)

	start := time.Now()
	if _, err := conn.WriteTo(b, &net.IPAddr{IP: dst}); err != nil {
		return nil, 0, false, nil
	}
	rb := make([]byte, 1500)
	for ctx.Err() == nil {
		n, peer, err := conn.ReadFrom(rb)
		if err != nil {
			return nil, 0, false, nil // timeout
		}
		from := peer.(*net.IPAddr).IP
		msg, err := icmp.ParseMessage(icmpv6Proto, rb[:n])
		if err != nil {
			continue
		}
		switch body := msg.Body.(type) {
		case *icmp.Echo:
			if msg.Type == ipv6.ICMPTypeEchoReply && body.ID == id && body.Seq == seq {
				return from, time.Since(start), true, nil
			}
		case *icmp.TimeExceeded:
			if quotedEcho6Matches(body.Data, id, seq) {
				return from, time.Since(start), false, nil
			}
		case *icmp.DstUnreach:
			if quotedEcho6Matches(body.Data, id, seq) {
				return from, time.Since(start), true, nil
			}
		}
	}
	return nil, 0, false, nil
}

// quotedEcho6Matches reports whether an ICMPv6 error's quoted datagram (the
// original 40-byte IPv6 header plus at least 8 bytes) is our echo request.
func quotedEcho6Matches(data []byte, id, seq int) bool {
	if len(data) < 48 || data[6] != icmpv6Proto || data[40] != byte(ipv6.ICMPTypeEchoRequest) {
		return false
	}
	return int(data[44])<<8|int(data[45]) == id && int(data[46])<<8|int(data[47]) == seq
}
