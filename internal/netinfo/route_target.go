package netinfo

import (
	"errors"
	"fmt"
	"net"
	"strings"
)

// parseRouteTarget decodes a "dest|mask|gateway" target (the format the
// Windows backend uses) into an IPv4 destination, prefix length and gateway.
// A 0.0.0.0 gateway yields a nil gateway.
func parseRouteTarget(target string) (dst net.IP, prefix int, gw net.IP, err error) {
	parts := strings.SplitN(target, "|", 3)
	if len(parts) != 3 {
		return nil, 0, nil, fmt.Errorf("invalid route target %q (expected dest|mask|gateway)", target)
	}
	dst = net.ParseIP(parts[0]).To4()
	mask := net.ParseIP(parts[1]).To4()
	gw = net.ParseIP(parts[2]).To4()
	if dst == nil || mask == nil || gw == nil {
		return nil, 0, nil, fmt.Errorf("invalid IP in route target %q", target)
	}
	ones, bits := net.IPMask(mask).Size()
	if bits == 0 {
		return nil, 0, nil, errors.New("non-contiguous netmask in route target")
	}
	if gw.Equal(net.IPv4zero) {
		gw = nil
	}
	return dst, ones, gw, nil
}

// splitRouteMetric separates the optional "|metric" suffix of a route-add
// target. BSD routes carry no comparable metric, so only 0 is accepted.
func splitRouteMetric(target string) (string, error) {
	if parts := strings.Split(target, "|"); len(parts) == 4 {
		if parts[3] != "" && parts[3] != "0" {
			return "", fmt.Errorf("route metrics are not supported on this platform")
		}
		return strings.Join(parts[:3], "|"), nil
	}
	return target, nil
}
