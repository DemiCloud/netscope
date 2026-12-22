package netinfo

import (
	"bufio"
	"net"
	"strconv"
	"strings"
)

// parseProcNetARP parses /proc/net/arp. Columns:
//
//	IP address  HW type  Flags  HW address  Mask  Device
//
// Incomplete entries (flags without ATF_COM 0x2, or an all-zero MAC) are
// skipped; ATF_PERM (0x4) entries are reported as "static". ifIndex maps a
// device name to its interface index (may be nil).
func parseProcNetARP(text string, ifIndex func(string) uint32) []ARPResult {
	var out []ARPResult
	sc := bufio.NewScanner(strings.NewReader(text))
	sc.Scan() // header
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 6 {
			continue
		}
		flags, _ := strconv.ParseUint(strings.TrimPrefix(f[2], "0x"), 16, 32)
		mac, err := net.ParseMAC(f[3])
		if err != nil || flags&0x2 == 0 || len(mac) != 6 || mac.String() == "00:00:00:00:00:00" {
			continue
		}
		if ip := net.ParseIP(f[0]).To4(); ip == nil {
			continue
		}
		typ := "dynamic"
		if flags&0x4 != 0 {
			typ = "static"
		}
		r := ARPResult{IP: f[0], MAC: mac.String(), Type: typ, Interface: f[5]}
		if ifIndex != nil {
			r.IfIndex = ifIndex(f[5])
		}
		out = append(out, r)
	}
	return out
}

// parseArpAn parses BSD/macOS `arp -an` output, e.g.
//
//	? (192.0.2.1) at 2:0:0:0:0:1 on en0 ifscope [ethernet]
//	? (192.0.2.9) at (incomplete) on en0 ifscope [ethernet]
//
// macOS prints MAC octets without leading zeros, which net.ParseMAC rejects,
// so each octet is padded first. Incomplete, broadcast and multicast entries
// are skipped.
func parseArpAn(text string, ifIndex func(string) uint32) []ARPResult {
	var out []ARPResult
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		lp, rp := strings.IndexByte(line, '('), strings.IndexByte(line, ')')
		if len(f) < 4 || lp < 0 || rp < lp {
			continue
		}
		ip := net.ParseIP(line[lp+1 : rp]).To4()
		at := -1
		for i, w := range f {
			if w == "at" {
				at = i
				break
			}
		}
		if ip == nil || at < 0 || at+1 >= len(f) || ip.IsMulticast() {
			continue
		}
		mac, ok := padMAC(f[at+1])
		if !ok || mac.String() == "ff:ff:ff:ff:ff:ff" {
			continue
		}
		typ := "dynamic"
		if strings.Contains(line, "permanent") {
			typ = "static"
		}
		r := ARPResult{IP: ip.String(), MAC: mac.String(), Type: typ}
		for i, w := range f {
			if w == "on" && i+1 < len(f) && ifIndex != nil {
				r.IfIndex = ifIndex(f[i+1])
			}
		}
		out = append(out, r)
	}
	return out
}

// padMAC parses a colon-separated MAC whose octets may be one digit long.
func padMAC(s string) (net.HardwareAddr, bool) {
	parts := strings.Split(s, ":")
	if len(parts) != 6 {
		return nil, false
	}
	for i, p := range parts {
		if len(p) == 1 {
			parts[i] = "0" + p
		}
	}
	m, err := net.ParseMAC(strings.Join(parts, ":"))
	return m, err == nil
}

// ifIndexByName returns the interface index for name, or 0.
func ifIndexByName(name string) uint32 {
	if ifc, err := net.InterfaceByName(name); err == nil {
		return uint32(ifc.Index)
	}
	return 0
}
