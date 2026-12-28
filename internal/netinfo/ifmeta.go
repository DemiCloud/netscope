package netinfo

import (
	"encoding/binary"
	"strings"
)

// bsdIfData is the part of FreeBSD's struct if_data that the interface list
// shows.
type bsdIfData struct {
	Type                              uint8
	Baudrate, Ipackets, Ierrors       uint64
	Opackets, Oerrors, Ibytes, Obytes uint64
	Iqdrops                           uint64
}

// parseIfList reads the interface messages of a FreeBSD 64-bit NET_RT_IFLIST
// dump, keyed by interface index. Go's syscall.IfData still has the layout
// from before FreeBSD 11, which shifts every counter.
func parseIfList(rib []byte) map[int]bsdIfData {
	const (
		rtmIfinfo = 0x0e
		header    = 16  // struct if_msghdr up to ifm_data
		used      = 104 // if_data up to the end of ifi_iqdrops
	)
	le := binary.LittleEndian
	out := map[int]bsdIfData{}
	for len(rib) >= 4 {
		n := int(le.Uint16(rib))
		if n < 4 || n > len(rib) {
			break
		}
		if rib[3] == rtmIfinfo && n >= header+used {
			d := rib[header:n]
			u := func(off int) uint64 { return le.Uint64(d[off:]) }
			out[int(le.Uint16(rib[12:]))] = bsdIfData{
				Type: d[0], Baudrate: u(16), Ipackets: u(24), Ierrors: u(32),
				Opackets: u(40), Oerrors: u(48), Ibytes: u(64), Obytes: u(72), Iqdrops: u(96),
			}
		}
		rib = rib[n:]
	}
	return out
}

// bsdIfKind maps an IANA ifType, as BSD kernels report it, to an interface
// category, or "" for a type that says nothing useful.
func bsdIfKind(t uint8) string {
	switch t {
	case 6, 135, 161: // ethernetCsmacd, l2vlan, ieee8023adLag
		return "ethernet"
	case 71: // ieee80211
		return "wifi"
	case 23, 131: // ppp, tunnel
		return "tunnel"
	case 209: // bridge
		return "virtual"
	}
	return ""
}

// parseResolvConf returns the name servers and the domain (else the first
// search domain) of a resolv.conf file.
func parseResolvConf(body string) (servers []string, domain string) {
	var search string
	for _, line := range strings.Split(body, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "nameserver":
			servers = append(servers, f[1])
		case "domain":
			domain = f[1]
		case "search":
			search = f[1]
		}
	}
	if domain == "" {
		domain = search
	}
	return servers, domain
}
