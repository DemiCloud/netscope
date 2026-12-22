package netinfo

import (
	"bytes"
	"net"
)

// Pure conversion of BSD routing-table entries (net.route dump) into the
// neutral RouteEntry / ARPResult types. The syscall and message parsing live
// in route_table_freebsd.go; this file has no OS dependency so it can be
// tested anywhere.

// FreeBSD rtentry flags (sys/net/route.h).
const (
	bsdRTFUp        = 0x1
	bsdRTFGateway   = 0x2
	bsdRTFHost      = 0x4
	bsdRTFReject    = 0x8
	bsdRTFDynamic   = 0x10
	bsdRTFModified  = 0x20
	bsdRTFLLInfo    = 0x400
	bsdRTFStatic    = 0x800
	bsdRTFBlackhole = 0x1000
	bsdRTFBroadcast = 0x400000
	bsdRTFMulticast = 0x800000
)

// bsdRoute is one IPv4 entry of the kernel routing table.
type bsdRoute struct {
	Flags   int
	IfIndex int
	Dst     net.IP           // destination
	Gateway net.IP           // next hop, nil when the gateway is a link address
	GwMAC   net.HardwareAddr // link-layer gateway (ARP entries), nil otherwise
	Mask    net.IP           // netmask, nil when absent
}

// routeEntries converts the unicast, active IPv4 routes in rs. ARP
// (RTF_LLINFO), broadcast and multicast entries are skipped.
func routeEntries(rs []bsdRoute) []RouteEntry {
	var out []RouteEntry
	for _, r := range rs {
		if r.Flags&bsdRTFUp == 0 || r.Flags&(bsdRTFLLInfo|bsdRTFBroadcast|bsdRTFMulticast) != 0 {
			continue
		}
		dst := r.Dst.To4()
		if dst == nil {
			continue
		}
		gw := "0.0.0.0"
		if g := r.Gateway.To4(); g != nil {
			gw = g.String()
		}
		typ := "direct"
		if r.Flags&bsdRTFGateway != 0 {
			typ = "indirect"
		}
		switch {
		case r.Flags&bsdRTFBlackhole != 0:
			typ = "blackhole"
		case r.Flags&bsdRTFReject != 0:
			typ = "reject"
		}
		proto := "kernel"
		switch {
		case r.Flags&(bsdRTFDynamic|bsdRTFModified) != 0:
			proto = "redirect"
		case r.Flags&bsdRTFStatic != 0:
			proto = "static"
		}
		out = append(out, RouteEntry{
			Dest:     dst.String(),
			Mask:     routeMask(r, dst),
			Gateway:  gw,
			IfIndex:  uint32(r.IfIndex),
			Protocol: proto,
			Type:     typ,
		})
	}
	return out
}

// routeMask returns the dotted netmask. A host route has no netmask in the
// kernel message; a default route (0.0.0.0) with none is /0.
func routeMask(r bsdRoute, dst net.IP) string {
	if m := r.Mask.To4(); m != nil {
		return m.String()
	}
	if r.Flags&bsdRTFHost == 0 && dst.Equal(net.IPv4zero) {
		return "0.0.0.0"
	}
	return "255.255.255.255"
}

// arpEntries converts the neighbour (RTF_LLINFO) entries in rs. Incomplete
// entries, which have no link-layer address yet, are skipped.
func arpEntries(rs []bsdRoute) []ARPResult {
	var out []ARPResult
	for _, r := range rs {
		if r.Flags&bsdRTFLLInfo == 0 || len(r.GwMAC) != 6 {
			continue
		}
		dst := r.Dst.To4()
		if dst == nil || dst.IsMulticast() || bytes.Equal(r.GwMAC, net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}) {
			continue
		}
		typ := "dynamic"
		if r.Flags&bsdRTFStatic != 0 {
			typ = "static"
		}
		out = append(out, ARPResult{
			IP:      dst.String(),
			MAC:     r.GwMAC.String(),
			Type:    typ,
			IfIndex: uint32(r.IfIndex),
		})
	}
	return out
}
