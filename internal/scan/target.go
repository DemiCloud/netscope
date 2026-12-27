package scan

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"
)

// findInterface returns the network interface whose address is in the same
// subnet as ip. Used to select the right interface for ARP scanning.
func findInterface(ip net.IP) (*net.Interface, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			var ipnet *net.IPNet
			switch v := addr.(type) {
			case *net.IPNet:
				ipnet = v
			case *net.IPAddr:
				ipnet = &net.IPNet{IP: v.IP, Mask: v.IP.DefaultMask()}
			}
			if ipnet != nil && ipnet.Contains(ip) {
				return &iface, nil
			}
		}
	}
	return nil, fmt.Errorf("no interface found for %s", ip)
}

// ExpandTarget is the exported form of expandTarget, for use by frontends
// that need to enumerate the full target range before starting a scan.
func ExpandTarget(target string) ([]net.IP, error) { return expandTarget(target) }

// maxV6Prefix is the shortest IPv6 prefix expandTarget enumerates (a /120 is
// 256 addresses). A /64 holds 2^64 addresses and cannot be swept; use
// multicast, NDP or mDNS discovery for those.
const maxV6PrefixLen = 120

// expandTarget parses a CIDR block or single IP (IPv4 or IPv6) and returns
// all host IPs. An IPv6 zone ("fe80::1%eth0") is dropped: the scanners pick
// the interface themselves.
func expandTarget(target string) ([]net.IP, error) {
	// Single IP
	bare := strings.TrimSuffix(strings.TrimPrefix(target, "["), "]")
	if i := strings.IndexByte(bare, '%'); i >= 0 && !strings.Contains(bare, "/") {
		bare = bare[:i]
	}
	if ip := net.ParseIP(bare); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return []net.IP{v4}, nil
		}
		return []net.IP{ip}, nil
	}

	// CIDR range
	ip, ipnet, err := net.ParseCIDR(target)
	if err != nil {
		if ips := resolveHostname(target); len(ips) > 0 {
			return ips, nil
		}
		return nil, fmt.Errorf("invalid target %q: must be an IP, CIDR or resolvable hostname", target)
	}

	if ip.To4() == nil {
		ones, bits := ipnet.Mask.Size()
		if ones < maxV6PrefixLen {
			return nil, fmt.Errorf("IPv6 prefix /%d of %d bits is too large to sweep (longest allowed is /%d)", ones, bits, maxV6PrefixLen)
		}
		var hosts []net.IP
		for cur := ip.Mask(ipnet.Mask); ipnet.Contains(cur); {
			host := make(net.IP, 16)
			copy(host, cur)
			hosts = append(hosts, host)
			incrementIP(cur)
		}
		return hosts, nil
	}

	// Normalise to 4-byte IPv4 so String() always gives dotted-quad notation.
	start := ip.Mask(ipnet.Mask).To4()

	var hosts []net.IP
	for cur := start; ipnet.Contains(cur); incrementIP(cur) {
		host := make(net.IP, 4)
		copy(host, cur)
		hosts = append(hosts, host)
	}

	// Drop network and broadcast addresses for IPv4 /31 and smaller
	if len(hosts) > 2 {
		hosts = hosts[1 : len(hosts)-1]
	}

	return hosts, nil
}

// resolveHostname resolves a plain hostname to its A and AAAA addresses. It
// returns nil for anything that is not a hostname or fails to resolve.
func resolveHostname(name string) []net.IP {
	if name == "" || strings.ContainsAny(name, "/% \t") {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, name)
	if err != nil {
		return nil
	}
	var out []net.IP
	for _, a := range addrs {
		if v4 := a.IP.To4(); v4 != nil {
			out = append(out, v4)
		} else {
			out = append(out, a.IP)
		}
	}
	return out
}

func incrementIP(ip net.IP) {
	for i := len(ip) - 1; i >= 0; i-- {
		ip[i]++
		if ip[i] != 0 {
			break
		}
	}
}
