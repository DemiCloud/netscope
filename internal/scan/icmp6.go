package scan

import (
	"context"
	"math/rand"
	"net"
	"os"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv6"
)

const icmpv6Proto = 58

// ping6 sends an ICMPv6 echo request to ip and returns (latency, hop limit,
// alive). It tries a raw socket first, then the unprivileged datagram socket.
// A link-local target needs its zone (interface) to be routable; when ip has
// none, every link-local-capable interface is tried.
func ping6(ctx context.Context, ip net.IP, zone string, timeout time.Duration) (time.Duration, uint8, bool) {
	if ip.IsLinkLocalUnicast() && zone == "" {
		for _, ifc := range v6LinkIfaces() {
			if lat, hl, ok := ping6(ctx, ip, ifc.Name, timeout); ok {
				return lat, hl, true
			}
		}
		return 0, 0, false
	}

	if lat, hl, ok, handled := ping6Native(ctx, ip, zone, timeout); handled {
		return lat, hl, ok
	}

	network := "ip6:ipv6-icmp"
	conn, err := icmp.ListenPacket(network, "::")
	if err != nil {
		network = "udp6"
		if conn, err = icmp.ListenPacket(network, "::"); err != nil {
			return 0, 0, false
		}
	}
	defer conn.Close()

	id := os.Getpid() & 0xffff
	seq := rand.Intn(0xffff) + 1
	b, err := (&icmp.Message{
		Type: ipv6.ICMPTypeEchoRequest,
		Body: &icmp.Echo{ID: id, Seq: seq, Data: []byte("netscope")},
	}).Marshal(nil)
	if err != nil {
		return 0, 0, false
	}

	deadline := time.Now().Add(timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	conn.SetDeadline(deadline)

	var dst net.Addr = &net.IPAddr{IP: ip, Zone: zone}
	if network == "udp6" {
		dst = &net.UDPAddr{IP: ip, Zone: zone}
	}

	p6 := conn.IPv6PacketConn()
	_ = p6.SetControlMessage(ipv6.FlagHopLimit, true)

	start := time.Now()
	if _, err := conn.WriteTo(b, dst); err != nil {
		return 0, 0, false
	}
	rb := make([]byte, 1500)
	for {
		n, cm, peer, err := p6.ReadFrom(rb)
		if err != nil {
			return 0, 0, false
		}
		rm, err := icmp.ParseMessage(icmpv6Proto, rb[:n])
		if err != nil || rm.Type != ipv6.ICMPTypeEchoReply {
			continue
		}
		echo, ok := rm.Body.(*icmp.Echo)
		// The datagram socket rewrites the id to its own; match the sequence only.
		if !ok || echo.Seq != seq || (network != "udp6" && echo.ID != id) {
			continue
		}
		var pip net.IP
		switch a := peer.(type) {
		case *net.IPAddr:
			pip = a.IP
		case *net.UDPAddr:
			pip = a.IP
		}
		if pip != nil && pip.Equal(ip) {
			var hl uint8
			if cm != nil {
				hl = uint8(cm.HopLimit)
			}
			return time.Since(start), hl, true
		}
	}
}

// pingAllNodes6 sends an echo request to ff02::1 (all nodes) on every
// link-local-capable interface and calls cb once per responder for up to
// timeout. This is the IPv6 replacement for sweeping a subnet: it finds the
// live neighbours without enumerating the (unsweepable) 2^64 address space.
func pingAllNodes6(ctx context.Context, timeout time.Duration, cb func(ip net.IP, iface string)) {
	ifcs := v6LinkIfaces()
	if len(ifcs) == 0 {
		return
	}
	conn, err := icmp.ListenPacket("udp6", "::")
	if err != nil {
		if conn, err = icmp.ListenPacket("ip6:ipv6-icmp", "::"); err != nil {
			return
		}
	}
	defer conn.Close()
	raw := false
	if _, ok := conn.LocalAddr().(*net.IPAddr); ok {
		raw = true
	}

	id := os.Getpid() & 0xffff
	b, err := (&icmp.Message{
		Type: ipv6.ICMPTypeEchoRequest,
		Body: &icmp.Echo{ID: id, Seq: 1, Data: []byte("netscope")},
	}).Marshal(nil)
	if err != nil {
		return
	}
	deadline := time.Now().Add(timeout)
	conn.SetDeadline(deadline)

	group := net.ParseIP("ff02::1")
	for _, ifc := range ifcs {
		var dst net.Addr = &net.UDPAddr{IP: group, Zone: ifc.Name}
		if raw {
			dst = &net.IPAddr{IP: group, Zone: ifc.Name}
		}
		_, _ = conn.WriteTo(b, dst)
	}

	seen := map[string]bool{}
	rb := make([]byte, 1500)
	for ctx.Err() == nil {
		n, peer, err := conn.ReadFrom(rb)
		if err != nil {
			return
		}
		rm, err := icmp.ParseMessage(icmpv6Proto, rb[:n])
		if err != nil || rm.Type != ipv6.ICMPTypeEchoReply {
			continue
		}
		var ip net.IP
		var zone string
		switch a := peer.(type) {
		case *net.IPAddr:
			ip, zone = a.IP, a.Zone
		case *net.UDPAddr:
			ip, zone = a.IP, a.Zone
		}
		key := ip.String() + "%" + zone
		if ip == nil || seen[key] {
			continue
		}
		seen[key] = true
		cb(ip, zone)
	}
}
