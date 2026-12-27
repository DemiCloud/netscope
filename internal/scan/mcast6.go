package scan

import (
	"net"
)

// Link-local IPv6 multicast groups used by SSDP and WS-Discovery.
const (
	ssdpGroup6 = "ff02::c" // UPnP/SSDP, port 1900
	wsdGroup6  = "ff02::c" // WS-Discovery, port 3702
)

// v6LinkIfaces lists the interfaces that can carry link-local IPv6 multicast:
// up, multicast-capable, not loopback, with a link-local IPv6 address.
func v6LinkIfaces() []net.Interface {
	all, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []net.Interface
	for _, ifc := range all {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagMulticast == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.To4() == nil && n.IP.IsLinkLocalUnicast() {
				out = append(out, ifc)
				break
			}
		}
	}
	return out
}

// openV6Search opens a UDP6 socket and sends each payload to group:port on
// every link-local interface. It returns the socket to read unicast replies
// from, or nil when IPv6 multicast is unavailable.
func openV6Search(group string, port int, payloads ...string) *net.UDPConn {
	ifcs := v6LinkIfaces()
	if len(ifcs) == 0 {
		return nil
	}
	conn, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6unspecified, Port: 0})
	if err != nil {
		return nil
	}
	sent := false
	for _, ifc := range ifcs {
		dst := &net.UDPAddr{IP: net.ParseIP(group), Port: port, Zone: ifc.Name}
		for _, p := range payloads {
			if _, err := conn.WriteTo([]byte(p), dst); err == nil {
				sent = true
			}
		}
	}
	if !sent {
		conn.Close()
		return nil
	}
	return conn
}
