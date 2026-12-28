//go:build freebsd || darwin

package netinfo

import (
	"net"
	"syscall"

	"golang.org/x/net/route"
)

// readBSDRoutes dumps the IPv4 routing table (sysctl net.route NET_RT_DUMP).
// Read-only.
func readBSDRoutes() []bsdRoute { return fetchBSDRoutes(route.RIBTypeRoute, 0) }

// fetchBSDRoutes runs one IPv4 net.route sysctl and decodes its route messages.
func fetchBSDRoutes(typ route.RIBType, arg int) []bsdRoute {
	rib, err := route.FetchRIB(syscall.AF_INET, typ, arg)
	if err != nil {
		return nil
	}
	msgs, err := route.ParseRIB(route.RIBTypeRoute, rib)
	if err != nil {
		return nil
	}
	var out []bsdRoute
	for _, m := range msgs {
		rm, ok := m.(*route.RouteMessage)
		if !ok || len(rm.Addrs) <= syscall.RTAX_NETMASK {
			continue
		}
		r := bsdRoute{Flags: rm.Flags, IfIndex: rm.Index}
		if a, ok := rm.Addrs[syscall.RTAX_DST].(*route.Inet4Addr); ok {
			r.Dst = net.IP(a.IP[:])
		} else {
			continue
		}
		switch g := rm.Addrs[syscall.RTAX_GATEWAY].(type) {
		case *route.Inet4Addr:
			r.Gateway = net.IP(g.IP[:])
		case *route.LinkAddr:
			r.GwMAC = net.HardwareAddr(g.Addr)
		}
		if a, ok := rm.Addrs[syscall.RTAX_NETMASK].(*route.Inet4Addr); ok {
			r.Mask = net.IP(a.IP[:])
		}
		out = append(out, r)
	}
	return out
}

// ReadRouteTable returns the IPv4 routing table of the default FIB.
func ReadRouteTable() []RouteEntry { return routeEntries(readBSDRoutes()) }
