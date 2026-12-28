package netinfo

import (
	"encoding/binary"
	"testing"
	"time"
)

func TestDHCPDedup(t *testing.T) {
	var d dhcpDedup
	now := time.Now()
	ev := DHCPEvent{Time: now, Type: DHCPDiscover, XID: 1, ClientMAC: "00:00:5e:00:53:01"}
	if !d.first(ev) {
		t.Fatal("first copy dropped")
	}
	if d.first(ev) {
		t.Fatal("second copy kept")
	}
	other := ev
	other.Type = DHCPRequest
	if !d.first(other) {
		t.Fatal("different message dropped")
	}
	ev.Time = now.Add(4 * time.Second)
	if !d.first(ev) {
		t.Fatal("retransmission dropped")
	}
}

// A relay forwards a client's message to the server from port 67 to port 67.
func TestDHCPRelayLeg(t *testing.T) {
	pkt := make([]byte, ipHeaderMinLen+udpHeaderLen+244)
	pkt[0], pkt[9] = 0x45, ipProtoUDP
	copy(pkt[12:], []byte{192, 0, 2, 1, 198, 51, 100, 41})
	udp := pkt[ipHeaderMinLen:]
	binary.BigEndian.PutUint16(udp[0:], dhcpBootpPort)
	binary.BigEndian.PutUint16(udp[2:], dhcpBootpPort)
	p := udp[udpHeaderLen:]
	p[2] = 6
	copy(p[24:], []byte{192, 0, 2, 1})
	binary.BigEndian.PutUint32(p[236:], dhcpMagic)
	copy(p[240:], []byte{53, 1, byte(DHCPDiscover), 255})

	ev, ok := parseDHCPPacket(pkt)
	if !ok || ev.Relay != "192.0.2.1" || ev.SrcIP != "192.0.2.1" || ev.DstIP != "198.51.100.41" {
		t.Fatalf("event = %+v, ok = %v", ev, ok)
	}
	var d dhcpDedup
	local := ev
	local.Relay = ""
	if !d.first(local) || !d.first(ev) || d.first(ev) {
		t.Fatal("a relayed copy is not the same message as the original")
	}
}
