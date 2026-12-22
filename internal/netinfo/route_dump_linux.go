//go:build linux

package netinfo

import (
	"encoding/binary"
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

// routeProtoNames maps rtm_protocol values to the names iproute2 prints.
var routeProtoNames = map[uint8]string{
	unix.RTPROT_REDIRECT: "redirect",
	unix.RTPROT_KERNEL:   "kernel",
	unix.RTPROT_BOOT:     "boot",
	unix.RTPROT_STATIC:   "static",
	unix.RTPROT_GATED:    "gated",
	unix.RTPROT_RA:       "ra",
	unix.RTPROT_MRT:      "mrt",
	unix.RTPROT_ZEBRA:    "zebra",
	unix.RTPROT_BIRD:     "bird",
	unix.RTPROT_DNROUTED: "dnrouted",
	unix.RTPROT_XORP:     "xorp",
	unix.RTPROT_NTK:      "ntk",
	unix.RTPROT_DHCP:     "dhcp",
	18:                   "keepalived",
	186:                  "bgp",
	187:                  "isis",
	188:                  "ospf",
	189:                  "rip",
	192:                  "eigrp",
}

// routeProtoName returns the iproute2 name for a routing protocol number, or
// its decimal value when unknown.
func routeProtoName(p uint8) string {
	if n, ok := routeProtoNames[p]; ok {
		return n
	}
	return fmt.Sprintf("%d", p)
}

// ifNameByIndex resolves an interface index to its name; replaced in tests.
var ifNameByIndex = func(idx uint32) string {
	if ifc, err := net.InterfaceByIndex(int(idx)); err == nil {
		return ifc.Name
	}
	return ""
}

// buildGetRoutes builds an RTM_GETROUTE dump request for IPv4.
func buildGetRoutes(seq uint32) []byte {
	body := make([]byte, rtMsgLen)
	body[0] = unix.AF_INET
	b := nlRequest(unix.RTM_GETROUTE, seq, body)
	binary.NativeEndian.PutUint16(b[6:], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
	return b
}

// parseRouteDump decodes the IPv4 main-table routes from one buffer of
// RTM_NEWROUTE messages. done is true once NLMSG_DONE is seen.
func parseRouteDump(buf []byte) (out []RouteEntry, done bool) {
	for len(buf) >= nlmsgHdrLen {
		l := int(binary.NativeEndian.Uint32(buf[0:]))
		typ := binary.NativeEndian.Uint16(buf[4:])
		if l < nlmsgHdrLen || l > len(buf) {
			break
		}
		msg := buf[nlmsgHdrLen:l]
		buf = buf[min((l+3)&^3, len(buf)):]
		switch typ {
		case unix.NLMSG_DONE:
			return out, true
		case unix.RTM_NEWROUTE:
		default:
			continue
		}
		if len(msg) < rtMsgLen || msg[0] != unix.AF_INET {
			continue
		}
		dstLen, table, proto, rtype := int(msg[1]), uint32(msg[4]), msg[5], msg[7]
		if rtype != unix.RTN_UNICAST && rtype != unix.RTN_BLACKHOLE &&
			rtype != unix.RTN_UNREACHABLE && rtype != unix.RTN_PROHIBIT {
			continue // local/broadcast/multicast live in the local table
		}
		e := RouteEntry{
			Dest:     "0.0.0.0",
			Mask:     net.IP(net.CIDRMask(dstLen, 32)).String(),
			Gateway:  "0.0.0.0",
			Protocol: routeProtoName(proto),
			Type:     "direct",
		}
		attrs := msg[rtMsgLen:]
		for len(attrs) >= 4 {
			al := int(binary.NativeEndian.Uint16(attrs[0:]))
			at := binary.NativeEndian.Uint16(attrs[2:])
			if al < 4 || al > len(attrs) {
				break
			}
			data := attrs[4:al]
			attrs = attrs[min((al+3)&^3, len(attrs)):]
			switch at {
			case unix.RTA_DST:
				if len(data) == 4 {
					e.Dest = net.IP(data).String()
				}
			case unix.RTA_GATEWAY:
				if len(data) == 4 {
					e.Gateway = net.IP(data).String()
					e.Type = "indirect"
				}
			case unix.RTA_OIF:
				if len(data) == 4 {
					e.IfIndex = binary.NativeEndian.Uint32(data)
				}
			case unix.RTA_PRIORITY:
				if len(data) == 4 {
					e.Metric = binary.NativeEndian.Uint32(data)
				}
			case unix.RTA_TABLE:
				if len(data) == 4 {
					table = binary.NativeEndian.Uint32(data)
				}
			}
		}
		if table != uint32(unix.RT_TABLE_MAIN) {
			continue
		}
		if e.IfIndex != 0 {
			e.Interface = ifNameByIndex(e.IfIndex)
		}
		out = append(out, e)
	}
	return out, false
}

// dumpRoutes asks the kernel for the IPv4 main routing table.
func dumpRoutes() ([]RouteEntry, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return nil, fmt.Errorf("netlink socket: %w", err)
	}
	defer unix.Close(fd)
	tv := unix.Timeval{Sec: 5}
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
	if err := unix.Sendto(fd, buildGetRoutes(nlSeq.Add(1)), 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, fmt.Errorf("netlink send: %w", err)
	}
	var all []RouteEntry
	buf := make([]byte, 1<<16)
	for {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			return nil, fmt.Errorf("netlink recv: %w", err)
		}
		part, done := parseRouteDump(buf[:n])
		all = append(all, part...)
		if done {
			return all, nil
		}
	}
}
