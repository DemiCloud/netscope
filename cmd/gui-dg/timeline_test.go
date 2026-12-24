package guidg

import (
	"net"
	"testing"
	"time"

	"github.com/demicloud/net-scope/internal/netinfo"
	"github.com/demicloud/net-scope/internal/scan"
)

var tlT0 = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

func count(t *timeline, typ string) int {
	n := 0
	for _, e := range t.events {
		if e.Type == typ {
			n++
		}
	}
	return n
}

func TestTimelineDedupe(t *testing.T) {
	tl := newTimeline()
	r := scan.Result{IP: net.ParseIP("192.0.2.1"), Alive: true, Hostname: "a.example.org"}
	tl.hostSeen(r, tlT0)
	tl.hostSeen(r, tlT0.Add(time.Second))
	tl.hostSeen(scan.Result{IP: net.ParseIP("192.0.2.2")}, tlT0) // not alive
	if len(tl.events) != 1 || tl.events[0].Type != tlHost || tl.events[0].Host != "192.0.2.1" {
		t.Fatalf("events = %+v", tl.events)
	}
	s := scan.Service{ID: "x", IP: "192.0.2.1", Port: 22, Name: "SSH", Version: "9.0"}
	tl.service(s, tlT0)
	tl.service(s, tlT0)
	tl.service(scan.Service{ID: "y", IP: "192.0.2.1"}, tlT0) // port 0
	tl.service(scan.Service{ID: "z", IP: "192.0.2.1", Port: 53, Proto: "udp", Name: "DNS"}, tlT0)
	if count(tl, tlService) != 2 || tl.events[1].Detail != "SSH on 22/tcp 9.0" || tl.events[2].Detail != "DNS on 53/udp" {
		t.Fatalf("events = %+v", tl.events)
	}
	tl.mdns(&scan.MDNSView{IP: "192.0.2.3", Key: "k", Name: "Printer"}, tlT0)
	tl.mdns(&scan.MDNSView{IP: "192.0.2.3", Key: "k", Name: "Printer"}, tlT0)
	tl.ssdp(&scan.SSDPView{IP: "192.0.2.4", Type: "Router"}, tlT0)
	tl.wsd(&scan.WSDView{IP: "192.0.2.5", Types: "Printer"}, tlT0)
	if count(tl, tlMDNS) != 1 || count(tl, tlSSDP) != 1 || count(tl, tlWSD) != 1 {
		t.Fatalf("events = %+v", tl.events)
	}
}

func TestTimelineNeighborNDPChanges(t *testing.T) {
	tl := newTimeline()
	l2 := &netinfo.L2DiscEvent{Protocol: "LLDP", SrcMAC: "02:00:5e:00:00:09", Device: "sw1", PortID: "Gi1"}
	tl.neighbor(l2, tlT0)
	tl.neighbor(l2, tlT0)
	tl.ndp(netinfo.NDPEvent{Kind: "NA", SrcMAC: ndpMAC, Target: "2001:db8::1", Link: ndpMAC}, tlT0)
	tl.ndp(netinfo.NDPEvent{Kind: "NA", SrcMAC: ndpMAC, Target: "2001:db8::1", Link: ndpMAC}, tlT0)
	tl.ndp(netinfo.NDPEvent{Kind: "NS", SrcMAC: ndpMAC, SrcIP: "::"}, tlT0) // DAD, no address
	tl.changes([]scan.Change{{IP: net.ParseIP("192.0.2.1"), Kind: scan.ChangePortOpened, Port: 22}}, tlT0)
	if count(tl, tlNeighbor) != 1 || count(tl, tlNDP) != 1 || count(tl, tlChange) != 1 || len(tl.events) != 3 {
		t.Fatalf("events = %+v", tl.events)
	}
	if got := tl.rows()[2]; got[1] != tlChange || got[2] != "192.0.2.1" {
		t.Errorf("row = %v", got)
	}
}

func dhcpEv(typ netinfo.DHCPMsgType, mac string) *netinfo.DHCPEvent {
	return &netinfo.DHCPEvent{Type: typ, ClientMAC: mac, ClientIP: "192.0.2.50"}
}

func TestTimelineDHCPChurn(t *testing.T) {
	const mac, other = "02:00:5e:00:00:21", "02:00:5e:00:00:22"
	tl := newTimeline()
	// Normal lease: one cycle, no flag.
	tl.dhcp(dhcpEv(netinfo.DHCPDiscover, mac), tlT0)
	tl.dhcp(dhcpEv(netinfo.DHCPAck, mac), tlT0)
	// A second client's single release must not count towards the first.
	tl.dhcp(dhcpEv(netinfo.DHCPRelease, other), tlT0)
	if count(tl, tlDHCPChurn) != 0 {
		t.Fatal("early churn flag")
	}
	tl.dhcp(dhcpEv(netinfo.DHCPRelease, mac), tlT0.Add(10*time.Second))
	tl.dhcp(dhcpEv(netinfo.DHCPDiscover, mac), tlT0.Add(20*time.Second))
	if count(tl, tlDHCPChurn) != 1 {
		t.Fatalf("churn = %d, events = %+v", count(tl, tlDHCPChurn), tl.events)
	}
	// Still bursting: no repeat flag.
	tl.dhcp(dhcpEv(netinfo.DHCPRelease, mac), tlT0.Add(30*time.Second))
	if count(tl, tlDHCPChurn) != 1 {
		t.Fatal("repeated flag within one burst")
	}
	// Slow cycles never trip it.
	slow := newTimeline()
	for i := 0; i < 6; i++ {
		slow.dhcp(dhcpEv(netinfo.DHCPDiscover, mac), tlT0.Add(time.Duration(i)*5*time.Minute))
	}
	if count(slow, tlDHCPChurn) != 0 {
		t.Error("slow cycles flagged")
	}
}

func TestTimelineCap(t *testing.T) {
	tl := newTimeline()
	for i := 0; i < timelineCap+10; i++ {
		tl.add(tlT0, tlChange, "192.0.2.1", string(rune('a'+i%26)))
	}
	if len(tl.events) != timelineCap {
		t.Fatalf("len = %d", len(tl.events))
	}
	tl.reset()
	if len(tl.events) != 0 || !tl.dirty {
		t.Error("reset")
	}
}
