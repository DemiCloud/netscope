package netinfo

import "strings"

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
