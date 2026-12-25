package netinfo

import "net"

// localAddrIfaces maps each local interface address to its interface name.
func localAddrIfaces() map[string]string {
	out := map[string]string{}
	ifs, _ := net.Interfaces()
	for _, ifc := range ifs {
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			if ip, _, err := net.ParseCIDR(a.String()); err == nil {
				out[ip.String()] = ifc.Name
			}
		}
	}
	return out
}

// scopeOf names where a socket bound to addr is reachable: a wildcard bind is
// open on every interface, a loopback bind on none, otherwise on the interface
// owning addr (empty when it is not a local address).
func scopeOf(addr string, local map[string]string) string {
	ip := net.ParseIP(addr)
	switch {
	case ip == nil:
		return ""
	case ip.IsUnspecified():
		return "all interfaces"
	case ip.IsLoopback():
		return "loopback"
	}
	return local[ip.String()]
}

// SocketScopes fills Scope on listening sockets: TCP in LISTEN and UDP with no
// remote peer.
func SocketScopes(socks []SocketEntry) {
	local := localAddrIfaces()
	for i, e := range socks {
		if e.State == "LISTEN" || (e.State == "" && e.RemoteAddr == "") {
			socks[i].Scope = scopeOf(e.LocalAddr, local)
		}
	}
}
