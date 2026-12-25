//go:build linux

package netinfo

import (
	"bufio"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
)

// AddRouteEntry adds a static IPv4 route to the main table with RTM_NEWROUTE.
// target is "dest|mask|gateway" or "dest|mask|gateway|metric"; the gateway is
// required and must be reachable on a connected network. Requires
// CAP_NET_ADMIN.
func AddRouteEntry(target string) error {
	var metric uint32
	if strings.Count(target, "|") == 3 {
		i := strings.LastIndex(target, "|")
		m, err := strconv.ParseUint(target[i+1:], 10, 32)
		if err != nil {
			return fmt.Errorf("invalid metric in route target %q", target)
		}
		metric, target = uint32(m), target[:i]
	}
	dst, prefix, gw, err := parseRouteTarget(target)
	if err != nil {
		return err
	}
	if gw == nil {
		return errors.New("a gateway is required to add a route")
	}
	return nlTransact(buildAddRoute(dst, prefix, gw, metric, nlSeq.Add(1)))
}

// ReadRouteTable returns the IPv4 routing table from /proc/net/route.
// Entries with the RTF_UP flag clear are skipped.
func ReadRouteTable() []RouteEntry {
	if out, err := dumpRoutes(); err == nil && len(out) > 0 {
		return out
	}
	return readProcRoutes()
}

// readProcRoutes is the fallback when netlink is unavailable; /proc/net/route
// carries no protocol column.
func readProcRoutes() []RouteEntry {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return nil
	}
	defer f.Close()

	var out []RouteEntry
	scanner := bufio.NewScanner(f)
	header := true
	for scanner.Scan() {
		line := scanner.Text()
		if header {
			header = false
			continue // skip column header row
		}
		fields := strings.Fields(line)
		// Columns: Iface Destination Gateway Flags RefCnt Use Metric Mask …
		if len(fields) < 8 {
			continue
		}
		dest, err1 := decodeHexIPLE(fields[1])
		gw, err2 := decodeHexIPLE(fields[2])
		mask, err3 := decodeHexIPLE(fields[7])
		if err1 != nil || err2 != nil || err3 != nil {
			continue
		}
		flags, _ := strconv.ParseUint(fields[3], 16, 32)
		if flags&0x01 == 0 { // RTF_UP clear — route not active
			continue
		}
		metric, _ := strconv.ParseUint(fields[6], 10, 32)
		routeType := "direct"
		if flags&0x02 != 0 { // RTF_GATEWAY
			routeType = "indirect"
		}
		out = append(out, RouteEntry{
			Dest:    dest,
			Mask:    mask,
			Gateway: gw,
			Metric:  uint32(metric),
			Type:    routeType,
		})
	}
	return out
}

// decodeHexIPLE converts an 8-character little-endian hex string (as found in
// /proc/net/route) into a dotted-decimal IPv4 string. E.g. "0101A8C0" → "192.168.1.1".
func decodeHexIPLE(s string) (string, error) {
	if len(s) != 8 {
		return "", fmt.Errorf("unexpected length %d", len(s))
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return "", err
	}
	// /proc/net/route stores addresses as little-endian 32-bit integers.
	// hex.DecodeString produces: b[0]=LSB … b[3]=MSB.
	// Network (wire) order is big-endian, so the first octet on the wire is
	// the MSB: b[3].b[2].b[1].b[0].
	// Example: 192.168.1.1 = 0xC0A80101 LE → bytes [0x01,0x01,0xA8,0xC0]
	//          → printed as b[3].b[2].b[1].b[0] = "192.168.1.1".
	return fmt.Sprintf("%d.%d.%d.%d", b[3], b[2], b[1], b[0]), nil
}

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

// DeleteRouteEntry removes an IPv4 route from the main table with
// RTM_DELROUTE. target is "dest|mask|gateway". Requires CAP_NET_ADMIN.
func DeleteRouteEntry(target string) error {
	dst, prefix, gw, err := parseRouteTarget(target)
	if err != nil {
		return err
	}
	return nlTransact(buildDelRoute(dst, prefix, gw, nlSeq.Add(1)))
}
