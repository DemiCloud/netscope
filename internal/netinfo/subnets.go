package netinfo

import "net"

// SubnetsFromInterfaces returns the network CIDR of every private (RFC 1918)
// IPv4 address on an up, non-loopback interface in entries, in order and
// without duplicates. It is the pure counterpart of DetectLocalSubnets for
// interface lists that come from a sensor ("if-snapshot") rather than from
// this host. Public ranges are never returned, so a firewall's WAN side is
// not offered as a scan target.
func SubnetsFromInterfaces(entries []InterfaceEntry) []string {
	seen := map[string]bool{}
	var out []string
	for _, e := range entries {
		if e.State != "up" || e.Type == "loopback" {
			continue
		}
		for _, a := range e.Addrs4 {
			ip, n, err := net.ParseCIDR(a)
			if err != nil || ip.To4() == nil || !isPrivateIP(ip.To4()) {
				continue
			}
			cidr := n.String()
			if !seen[cidr] {
				seen[cidr] = true
				out = append(out, cidr)
			}
		}
	}
	return out
}
