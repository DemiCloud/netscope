package netinfo

import (
	"fmt"
	"net"
	"sort"
	"strings"
)

// RouteFinding is one routing-table problem found by RouteFindings.
type RouteFinding struct {
	Kind   string `json:"kind"` // "duplicate-default"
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
