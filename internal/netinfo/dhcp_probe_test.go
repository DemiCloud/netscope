package netinfo

import (
	"encoding/binary"
	"net"
	"slices"
	"testing"
)

func TestDHCPDiscoverFrame(t *testing.T) {
	mac := net.HardwareAddr{0x00, 0x00, 0x5e, 0x00, 0x53, 0x01}
	f := dhcpBroadcastFrame(mac, dhcpDiscover(mac, 0x01020304))
	ev, ok := dhcpFromEthernet(f)
	if !ok || ev.Type != DHCPDiscover || ev.XID != 0x01020304 || ev.ClientMAC != mac.String() {
		t.Fatalf("parsed %+v, %v", ev, ok)
	}
	if ev.SrcIP != "0.0.0.0" || ev.DstIP != "255.255.255.255" {
		t.Errorf("%s -> %s", ev.SrcIP, ev.DstIP)
	}
	// A correct checksum makes the sum over the covered bytes come out zero.
	ip := f[etherHeaderLen:]
	if c := inetChecksum(0, ip[:ipHeaderMinLen]); c != 0 {
		t.Errorf("IP checksum off: %#x", c)
	}
	udp := ip[ipHeaderMinLen:]
	sum := uint32(ipProtoUDP) + uint32(len(udp))
	for i := 12; i < ipHeaderMinLen; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(ip[i:]))
	}
	if c := inetChecksum(sum, udp); c != 0 {
		t.Errorf("UDP checksum off: %#x", c)
	}
}

func TestDHCPOfferOptions(t *testing.T) {
	mac := net.HardwareAddr{0x00, 0x00, 0x5e, 0x00, 0x53, 0x01}
	p := dhcpDiscover(mac, 7)
	p[0] = 2
	copy(p[16:], []byte{192, 0, 2, 50})
	clear(p[240:])
	copy(p[240:], []byte{53, 1, 2, 54, 4, 192, 0, 2, 1, 1, 4, 255, 255, 255, 0,
		3, 4, 192, 0, 2, 1, 6, 8, 192, 0, 2, 2, 192, 0, 2, 3, 51, 4, 0, 0, 14, 16, 255})
	ev, ok := parseDHCPPayload(p)
	if !ok || ev.OfferedIP != "192.0.2.50" || ev.ServerIP != "192.0.2.1" ||
		ev.SubnetMask != "255.255.255.0" || ev.LeaseSecs != 3600 ||
		!slices.Equal(ev.Routers, []string{"192.0.2.1"}) ||
		!slices.Equal(ev.DNS, []string{"192.0.2.2", "192.0.2.3"}) {
		t.Fatalf("parsed %+v, %v", ev, ok)
	}
}

func TestDHCPOffersOnePerServer(t *testing.T) {
	o := dhcpOffers{xid: 7, mac: "00:00:5e:00:53:01", iface: "eth0"}
	offer := DHCPEvent{Type: DHCPOffer, XID: 7, ClientMAC: o.mac, ServerIP: "192.0.2.1"}
	ev, ok := o.accept(offer)
	if !ok || ev.Iface != "eth0" {
		t.Fatalf("first offer: %+v, %v", ev, ok)
	}
	if _, ok := o.accept(offer); ok {
		t.Error("repeat accepted")
	}
	for name, ev := range map[string]DHCPEvent{
		"other xid":    {Type: DHCPOffer, XID: 8, ClientMAC: o.mac, ServerIP: "192.0.2.9"},
		"other client": {Type: DHCPOffer, XID: 7, ClientMAC: "00:00:5e:00:53:02", ServerIP: "192.0.2.9"},
		"our discover": {Type: DHCPDiscover, XID: 7, ClientMAC: o.mac},
	} {
		if _, ok := o.accept(ev); ok {
			t.Errorf("%s accepted", name)
		}
	}
	// A second server with no server identifier is told apart by its source.
	rogue := DHCPEvent{Type: DHCPOffer, XID: 7, ClientMAC: o.mac, SrcIP: "192.0.2.66"}
	if ev, ok := o.accept(rogue); !ok || ev.ServerIP != "192.0.2.66" {
		t.Errorf("rogue: %+v, %v", ev, ok)
	}
}
