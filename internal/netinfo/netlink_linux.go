//go:build linux

package netinfo

import (
	"encoding/binary"
	"fmt"
	"syscall"

	"golang.org/x/sys/unix"
)

// Minimal rtnetlink request support (no CGo, no third-party library). The
// builders and the ACK parser are pure so they can be unit-tested.

const (
	nlmsgHdrLen = 16
	ndMsgLen    = 12 // struct ndmsg
	rtMsgLen    = 12 // struct rtmsg
)

// nlAttr encodes one rtattr (length, type, payload) padded to 4 bytes.
func nlAttr(typ uint16, data []byte) []byte {
	l := 4 + len(data)
	b := make([]byte, (l+3)&^3)
	binary.NativeEndian.PutUint16(b[0:], uint16(l))
	binary.NativeEndian.PutUint16(b[2:], typ)
	copy(b[4:], data)
	return b
}

// nlRequest wraps body in an nlmsghdr with NLM_F_REQUEST|NLM_F_ACK.
func nlRequest(typ uint16, seq uint32, body []byte) []byte {
	b := make([]byte, nlmsgHdrLen+len(body))
	binary.NativeEndian.PutUint32(b[0:], uint32(len(b)))
	binary.NativeEndian.PutUint16(b[4:], typ)
	binary.NativeEndian.PutUint16(b[6:], unix.NLM_F_REQUEST|unix.NLM_F_ACK)
	binary.NativeEndian.PutUint32(b[8:], seq)
	copy(b[nlmsgHdrLen:], body)
	return b
}

// buildDelNeigh builds an RTM_DELNEIGH request for an IPv4 neighbour.
func buildDelNeigh(ifindex int, ip4 []byte, seq uint32) []byte {
	body := make([]byte, ndMsgLen)
	body[0] = unix.AF_INET
	binary.NativeEndian.PutUint32(body[4:], uint32(ifindex))
	body = append(body, nlAttr(unix.NDA_DST, ip4)...)
	return nlRequest(unix.RTM_DELNEIGH, seq, body)
}

// buildDelRoute builds an RTM_DELROUTE request for an IPv4 route in the main
// table. gw may be nil for a directly connected route.
func buildDelRoute(dst []byte, prefixLen int, gw []byte, seq uint32) []byte {
	body := make([]byte, rtMsgLen)
	body[0] = unix.AF_INET
	body[1] = byte(prefixLen)
	body[4] = unix.RT_TABLE_MAIN
	body[6] = unix.RT_SCOPE_NOWHERE
	if prefixLen > 0 {
		body = append(body, nlAttr(unix.RTA_DST, dst)...)
	}
	if gw != nil {
		body = append(body, nlAttr(unix.RTA_GATEWAY, gw)...)
	}
	return nlRequest(unix.RTM_DELROUTE, seq, body)
}

// buildAddRoute builds an RTM_NEWROUTE request for a static IPv4 unicast route
// in the main table. It fails if the route already exists (NLM_F_EXCL). The
// kernel picks the output interface from the gateway.
func buildAddRoute(dst []byte, prefixLen int, gw []byte, metric uint32, seq uint32) []byte {
	body := make([]byte, rtMsgLen)
	body[0] = unix.AF_INET
	body[1] = byte(prefixLen)
	body[4] = unix.RT_TABLE_MAIN
	body[5] = unix.RTPROT_STATIC
	body[6] = unix.RT_SCOPE_UNIVERSE
	body[7] = unix.RTN_UNICAST
	if prefixLen > 0 {
		body = append(body, nlAttr(unix.RTA_DST, dst)...)
	}
	body = append(body, nlAttr(unix.RTA_GATEWAY, gw)...)
	if metric != 0 {
		m := make([]byte, 4)
		binary.NativeEndian.PutUint32(m, metric)
		body = append(body, nlAttr(unix.RTA_PRIORITY, m)...)
	}
	req := nlRequest(unix.RTM_NEWROUTE, seq, body)
	binary.NativeEndian.PutUint16(req[6:], unix.NLM_F_REQUEST|unix.NLM_F_ACK|unix.NLM_F_CREATE|unix.NLM_F_EXCL)
	return req
}

// nlAckError parses a netlink reply and returns the error carried by an
// NLMSG_ERROR message (nil for a plain ACK).
func nlAckError(reply []byte) error {
	for len(reply) >= nlmsgHdrLen {
		l := int(binary.NativeEndian.Uint32(reply[0:]))
		typ := binary.NativeEndian.Uint16(reply[4:])
		if l < nlmsgHdrLen || l > len(reply) {
			break
		}
		if typ == unix.NLMSG_ERROR && l >= nlmsgHdrLen+4 {
			if code := int32(binary.NativeEndian.Uint32(reply[nlmsgHdrLen:])); code != 0 {
				return syscall.Errno(-code)
			}
			return nil
		}
		reply = reply[(l+3)&^3:]
	}
	return fmt.Errorf("netlink: no acknowledgement")
}

// nlTransact sends one request on a NETLINK_ROUTE socket and returns the
// kernel's verdict.
func nlTransact(req []byte) error {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return fmt.Errorf("netlink socket: %w", err)
	}
	defer unix.Close(fd)
	tv := unix.Timeval{Sec: 5}
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
	if err := unix.Sendto(fd, req, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return fmt.Errorf("netlink send: %w", err)
	}
	buf := make([]byte, 4096)
	n, _, err := unix.Recvfrom(fd, buf, 0)
	if err != nil {
		return fmt.Errorf("netlink recv: %w", err)
	}
	return nlAckError(buf[:n])
}
