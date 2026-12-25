package netinfo

import (
	"fmt"
	"net"
	"sort"
	"strings"
)

// RouteFinding is one routing-table problem found by RouteFindings.
type RouteFinding struct {
	Kind   string `json:"kind"` // "duplicate-default", "asymmetric-risk"
	Detail string `json:"detail"`
}

// isDefaultRoute reports whether e is a default route (/0), IPv4 or IPv6.
func isDefaultRoute(e RouteEntry) bool {
	switch e.Dest {
	case "0.0.0.0":
		m := net.ParseIP(e.Mask).To4()
		return m != nil && m.Equal(net.IPv4zero)
	case "::", "::/0":
		return e.Mask == "" || e.Mask == "::" || e.Mask == "0"
	case "default":
		return true
	}
	return false
}

// RouteFindings inspects a routing table for misconfigurations. A duplicate
// default gateway is two default routes at the best (lowest) metric that leave
// through different interfaces: the OS then picks between them arbitrarily, so
// traffic can leave by either link.
func RouteFindings(routes []RouteEntry) []RouteFinding {
	out := dupDefaultFindings(routes)
	out = append(out, overlapFindings(routes)...)
	return append(out, sameGatewayFindings(routes)...)
}

// GatewayBinding ties one default gateway to the interface that reaches it.
type GatewayBinding struct {
	Gateway   string `json:"gateway"`
	Interface string `json:"interface"`
	MAC       string `json:"mac,omitempty"`
	Metric    uint32 `json:"metric"`
	Active    bool   `json:"active"` // at the best (lowest) metric
}

// GatewayBindings lists the default gateways with their interface, metric and
// MAC, best metric first. Active marks those at the lowest metric.
func GatewayBindings(routes []RouteEntry) []GatewayBinding {
	var out []GatewayBinding
	seen := map[string]bool{}
	for _, r := range routes {
		if !isDefaultRoute(r) || r.Gateway == "" || r.Gateway == "0.0.0.0" || r.Gateway == "::" {
			continue
		}
		k := routeIface(r) + "|" + r.Gateway
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, GatewayBinding{Gateway: r.Gateway, Interface: routeIface(r), MAC: r.GatewayMAC, Metric: r.Metric})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Metric != out[j].Metric {
			return out[i].Metric < out[j].Metric
		}
		return out[i].Interface < out[j].Interface
	})
	for i := range out {
		out[i].Active = out[i].Metric == out[0].Metric
	}
	return out
}

// GatewayMACs fills GatewayMAC on routes from the neighbour table.
func GatewayMACs(routes []RouteEntry, arp []ARPResult) {
	mac := map[string]string{}
	for _, a := range arp {
		mac[a.IP] = strings.ToLower(a.MAC)
	}
	for i, r := range routes {
		if r.Gateway != "" {
			routes[i].GatewayMAC = mac[r.Gateway]
		}
	}
}

// sameGatewayFindings reports default routes whose different gateway
// addresses or interfaces resolve to one MAC: a single device is reachable over
// two links, so its replies can return by the other one.
func sameGatewayFindings(routes []RouteEntry) []RouteFinding {
	byMAC := map[string]map[string]bool{}
	for _, r := range routes {
		if !isDefaultRoute(r) || r.GatewayMAC == "" {
			continue
		}
		if byMAC[r.GatewayMAC] == nil {
			byMAC[r.GatewayMAC] = map[string]bool{}
		}
		byMAC[r.GatewayMAC][routeIface(r)+" via "+r.Gateway] = true
	}
	var out []RouteFinding
	for mac, set := range byMAC {
		if len(set) < 2 {
			continue
		}
		var legs []string
		for l := range set {
			legs = append(legs, l)
		}
		sort.Strings(legs)
		out = append(out, RouteFinding{Kind: "asymmetric-risk",
			Detail: fmt.Sprintf("gateway %s is one device reached by %s", mac, strings.Join(legs, " and "))})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Detail < out[j].Detail })
	return out
}

// overlapFindings reports the same on-link prefix reachable through two
// interfaces at the best metric: replies can leave by a different link than the
// request arrived on (asymmetric return path).
func overlapFindings(routes []RouteEntry) []RouteFinding {
	type key struct{ dest, mask string }
	by := map[key][]RouteEntry{}
	for _, r := range routes {
		if isDefaultRoute(r) || r.Dest == "" || r.Mask == "255.255.255.255" || r.Mask == "/32" || r.Mask == "/128" {
			continue
		}
		if ip := net.ParseIP(r.Dest); ip == nil || ip.IsLoopback() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.Equal(net.IPv4bcast) {
			continue
		}
		if g := r.Gateway; g != "" && g != "0.0.0.0" && g != "::" && !strings.EqualFold(g, "on-link") {
			continue
		}
		k := key{r.Dest, r.Mask}
		by[k] = append(by[k], r)
	}
	var out []RouteFinding
	for k, rs := range by {
		best := rs[0].Metric
		for _, r := range rs {
			if r.Metric < best {
				best = r.Metric
			}
		}
		ifs := map[string]bool{}
		for _, r := range rs {
			if r.Metric == best {
				ifs[routeIface(r)] = true
			}
		}
		if len(ifs) < 2 {
			continue
		}
		var names []string
		for n := range ifs {
			names = append(names, n)
		}
		sort.Strings(names)
		out = append(out, RouteFinding{Kind: "asymmetric-risk",
			Detail: fmt.Sprintf("%s/%s is on-link on %s: replies may leave by another interface", k.dest, k.mask, strings.Join(names, " and "))})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Detail < out[j].Detail })
	return out
}

func routeIface(r RouteEntry) string {
	if r.Interface != "" {
		return r.Interface
	}
	return fmt.Sprintf("#%d", r.IfIndex)
}

func dupDefaultFindings(routes []RouteEntry) []RouteFinding {
	var defs []RouteEntry
	for _, r := range routes {
		if isDefaultRoute(r) && r.Gateway != "" && r.Gateway != "0.0.0.0" && r.Gateway != "::" {
			defs = append(defs, r)
		}
	}
	if len(defs) < 2 {
		return nil
	}
	best := defs[0].Metric
	for _, r := range defs {
		if r.Metric < best {
			best = r.Metric
		}
	}
	ifaceOf := func(r RouteEntry) string {
		if r.Interface != "" {
			return r.Interface
		}
		return fmt.Sprintf("#%d", r.IfIndex)
	}
	seen := map[string]bool{}
	var tops []string
	for _, r := range defs {
		if r.Metric != best {
			continue
		}
		k := ifaceOf(r) + " via " + r.Gateway
		if !seen[k] {
			seen[k] = true
			tops = append(tops, k)
		}
	}
	ifaces := map[string]bool{}
	for _, r := range defs {
		if r.Metric == best {
			ifaces[ifaceOf(r)] = true
		}
	}
	if len(ifaces) < 2 {
		return nil
	}
	sort.Strings(tops)
	return []RouteFinding{{
		Kind:   "duplicate-default",
		Detail: fmt.Sprintf("duplicate default gateways at metric %d: %s", best, strings.Join(tops, ", ")),
	}}
}
