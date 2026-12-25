//go:build freebsd || darwin

package netinfo

import (
	"fmt"
	"net"
	"os"
	"sync/atomic"
	"syscall"

	"golang.org/x/net/route"
)

var bsdRouteSeq atomic.Int32

// bsdRouteChange sends one RTM_ADD or RTM_DELETE for an IPv4 route down a
// routing socket (AF_ROUTE). The kernel reports failure as the errno of the
// write, so no reply is read. gw may be nil (on-link). Requires root.
func bsdRouteChange(typ int, dst net.IP, prefix int, gw net.IP) error {
	fd, err := syscall.Socket(syscall.AF_ROUTE, syscall.SOCK_RAW, syscall.AF_UNSPEC)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)

	addrs := make([]route.Addr, syscall.RTAX_MAX)
	addrs[syscall.RTAX_DST] = inet4(dst)
	flags := syscall.RTF_UP | syscall.RTF_STATIC
	if gw != nil {
		addrs[syscall.RTAX_GATEWAY] = inet4(gw)
		flags |= syscall.RTF_GATEWAY
	}
	if prefix == 32 {
		flags |= syscall.RTF_HOST
	} else {
		addrs[syscall.RTAX_NETMASK] = inet4(net.IP(net.CIDRMask(prefix, 32)))
	}
	msg := &route.RouteMessage{
		Version: syscall.RTM_VERSION,
		Type:    typ,
		Flags:   flags,
		ID:      uintptr(os.Getpid()),
		Seq:     int(bsdRouteSeq.Add(1)),
		Addrs:   addrs,
	}
	b, err := msg.Marshal()
	if err != nil {
		return err
	}
	_, err = syscall.Write(fd, b)
	return err
}

func inet4(ip net.IP) *route.Inet4Addr {
	a := &route.Inet4Addr{}
	copy(a.IP[:], ip.To4())
	return a
}

// AddRouteEntry adds a static IPv4 route with RTM_ADD. target is
// "dest|mask|gateway"; the gateway is required. Requires root.
func AddRouteEntry(target string) error {
	target, err := splitRouteMetric(target)
	if err != nil {
		return err
	}
	dst, prefix, gw, err := parseRouteTarget(target)
	if err != nil {
		return err
	}
	if gw == nil {
		return fmt.Errorf("a gateway is required")
	}
	return bsdRouteChange(syscall.RTM_ADD, dst, prefix, gw)
}

// DeleteRouteEntry removes an IPv4 route with RTM_DELETE. target is
// "dest|mask|gateway". Requires root.
func DeleteRouteEntry(target string) error {
	dst, prefix, gw, err := parseRouteTarget(target)
	if err != nil {
		return err
	}
	return bsdRouteChange(syscall.RTM_DELETE, dst, prefix, gw)
}
