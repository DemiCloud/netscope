package netinfo

import (
	"encoding/binary"
	"net"
	"strings"
)

// ReadNeighborsV6 (per-OS) returns the operating system's IPv6 neighbour
// cache: every address the OS has resolved to a MAC. It needs no privileges
// and no packet capture, so it is the baseline IPv6 evidence; passive NDP
// capture adds hosts the OS never talked to.

// v6Neighbour reports whether ip/mac is a usable unicast IPv6 binding and
// returns it as an ARPResult. A zone suffix ("%en0") is stripped.
func v6Neighbour(ip, mac, typ string, ifIndex uint32) (ARPResult, bool) {
	if i := strings.IndexByte(ip, '%'); i >= 0 {
		ip = ip[:i]
	}
	a := net.ParseIP(ip)
	if a == nil || a.To4() != nil || a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() {
		return ARPResult{}, false
	}
	hw, err := net.ParseMAC(mac)
	if err != nil || len(hw) != 6 || hw[0]&1 != 0 || mac == "00:00:00:00:00:00" {
		return ARPResult{}, false
	}
	return ARPResult{IP: a.String(), MAC: hw.String(), Type: typ, IfIndex: ifIndex}, true
}

// parseNdpAn parses BSD/macOS `ndp -an` output:
//
//	Neighbor                   Linklayer Address  Netif Expire    S Flags
//	fe80::1%en0                2:0:0:0:0:1        en0   23h59m38s S R
//	2001:db8::9                (incomplete)       en0   expired   N
func parseNdpAn(text string, ifIndex func(string) uint32) []ARPResult {
	var out []ARPResult
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) < 3 {
			continue
		}
		mac, ok := padMAC(f[1])
		if !ok {
			continue // header, "(incomplete)"
		}
		var idx uint32
		if ifIndex != nil {
			idx = ifIndex(f[2])
		}
		if r, ok := v6Neighbour(f[0], mac.String(), "dynamic", idx); ok {
			out = append(out, r)
		}
	}
	return out
}

// parseIPNetTable2 decodes a Windows MIB_IPNET_TABLE2 (GetIpNetTable2, x64
// layout: 8-byte header, 88-byte MIB_IPNET_ROW2 rows) into IPv6 bindings.
func parseIPNetTable2(buf []byte, le binary.ByteOrder) []ARPResult {
	const hdr, row = 8, 88
	if len(buf) < hdr {
		return nil
	}
	n := int(le.Uint32(buf))
	var out []ARPResult
	for i := 0; i < n && hdr+(i+1)*row <= len(buf); i++ {
		r := buf[hdr+i*row : hdr+(i+1)*row]
		if le.Uint16(r) != 23 { // AF_INET6
			continue
		}
		state := le.Uint32(r[76:])
		ml := int(le.Uint32(r[72:]))
		if state < 2 || state > 6 || ml != 6 { // PROBE..PERMANENT, Ethernet only
			continue
		}
		typ := "dynamic"
		if state == 6 {
			typ = "static"
		}
		ip := net.IP(r[8:24]).String()
		if a, ok := v6Neighbour(ip, net.HardwareAddr(r[40:46]).String(), typ, le.Uint32(r[28:])); ok {
			out = append(out, a)
		}
	}
	return out
}
