package scan

import (
	"net"
	"testing"
	"time"

	"github.com/demicloud/netscope/internal/netinfo"
)

func arpMsg(ip, mac string) ServiceMsg {
	return ServiceMsg{ARPEntry: &netinfo.ARPResult{IP: ip, MAC: mac}}
}

func wsd(ip, uuid string) ServiceMsg {
	return ServiceMsg{BcastIP: ip, BcastSvc: &ServiceInfo{Source: "wsd"}, WSDView: &WSDView{IP: ip, EndpointUUID: uuid}}
}

func idOf(h *hostTable, ip string) string { return h.hosts[ip].ID }

func TestHostIDGlobalMACAcrossIPs(t *testing.T) {
	var h hostTable
	now := time.Now()
	h.observe(&ServiceMsg{ARPEntry: &netinfo.ARPResult{IP: "192.0.2.1", MAC: "00:00:5e:00:53:01"}}, now)
	m := arpMsg("192.0.2.9", "00:00:5e:00:53:01")
	h.observe(&m, now)
	if idOf(&h, "192.0.2.1") == "" || idOf(&h, "192.0.2.1") != idOf(&h, "192.0.2.9") {
		t.Errorf("same global MAC got different IDs: %q %q", idOf(&h, "192.0.2.1"), idOf(&h, "192.0.2.9"))
	}
}

func TestHostIDRandomizedMACNeverMerges(t *testing.T) {
	var h hostTable
	now := time.Now()
	for _, m := range []ServiceMsg{arpMsg("192.0.2.1", "02:00:00:00:00:01"), arpMsg("192.0.2.2", "02:00:00:00:00:01")} {
		h.observe(&m, now)
	}
	if idOf(&h, "192.0.2.1") == idOf(&h, "192.0.2.2") {
		t.Error("a randomised MAC alone linked two addresses")
	}
}

func TestHostIDSharedVirtualMACNeverMerges(t *testing.T) {
	var h hostTable
	now := time.Now()
	for _, m := range []ServiceMsg{arpMsg("192.0.2.1", "00:00:5e:00:01:0a"), arpMsg("192.0.2.2", "00:00:5e:00:01:0a")} {
		h.observe(&m, now)
	}
	if idOf(&h, "192.0.2.1") == idOf(&h, "192.0.2.2") {
		t.Error("a VRRP MAC linked two routers")
	}
}

func TestHostIDRouterInterfacesShareWSDUUID(t *testing.T) {
	var h hostTable
	now := time.Now()
	h.init(now)
	h.learnUntil = now.Add(-time.Hour) // events are live
	for _, m := range []ServiceMsg{
		arpMsg("192.0.2.1", "00:00:5e:00:53:01"), wsd("192.0.2.1", "u1"),
		arpMsg("198.51.100.1", "00:00:5e:00:53:02"),
	} {
		h.observeEv(&m, now, nil)
	}
	_, evs := h.observeEv(ptr(wsd("198.51.100.1", "u1")), now, nil)
	if idOf(&h, "192.0.2.1") != idOf(&h, "198.51.100.1") {
		// two different global MACs (3 each) never match; the UUID (4) plus no MAC does not reach
		// the threshold against an already-separate record unless alone: it does (4 >= 3).
		t.Fatalf("interfaces not linked: %q %q", idOf(&h, "192.0.2.1"), idOf(&h, "198.51.100.1"))
	}
	for _, e := range evs {
		if e.Kind == EventNewDevice {
			t.Errorf("extra interface reported as a new device: %+v", e)
		}
	}
}

func ptr(m ServiceMsg) *ServiceMsg { return &m }

func TestHostIDWSDMismatchConflicts(t *testing.T) {
	var h hostTable
	now := time.Now()
	for _, m := range []ServiceMsg{
		wsd("192.0.2.1", "u1"), arpMsg("192.0.2.1", "00:00:5e:00:53:01"),
		wsd("192.0.2.2", "u2"), arpMsg("192.0.2.2", "00:00:5e:00:53:01"),
	} {
		h.observe(&m, now)
	}
	if idOf(&h, "192.0.2.1") == idOf(&h, "192.0.2.2") {
		t.Error("different WSD UUIDs were merged")
	}
}

func TestHostIDLaterEvidenceMergesSmallerWins(t *testing.T) {
	var h hostTable
	now := time.Now()
	h.observe(ptr(wsd("192.0.2.1", "u1")), now)
	h.observe(ptr(wsd("198.51.100.1", "u1")), now) // same UUID: already one device
	h.observe(ptr(arpMsg("192.0.2.7", "00:00:5e:00:53:07")), now)
	a, b := idOf(&h, "192.0.2.1"), idOf(&h, "192.0.2.7")
	if a != idOf(&h, "198.51.100.1") || a == b {
		t.Fatalf("setup ids %q %q %q", a, idOf(&h, "198.51.100.1"), b)
	}
	h.observe(ptr(wsd("192.0.2.7", "u1")), now) // bridges the two
	want := a
	if b < a {
		want = b
	}
	for _, ip := range []string{"192.0.2.1", "198.51.100.1", "192.0.2.7"} {
		if idOf(&h, ip) != want {
			t.Errorf("%s id = %q, want %q", ip, idOf(&h, ip), want)
		}
	}
}

func TestHostIDPersistence(t *testing.T) {
	var h hostTable
	now := time.Now()
	h.observe(ptr(arpMsg("192.0.2.1", "00:00:5e:00:53:01")), now)
	id := idOf(&h, "192.0.2.1")
	var g hostTable
	g.load(h.export(), now)
	if idOf(&g, "192.0.2.1") != id {
		t.Error("ID lost across export/load")
	}
	g.observe(ptr(arpMsg("192.0.2.2", "00:00:5e:00:53:01")), now)
	if idOf(&g, "192.0.2.2") != id {
		t.Error("loaded identifiers not indexed")
	}
	// records saved before identities existed get one
	old := h.export()
	old[0].ID, old[0].Idents = "", nil
	var m hostTable
	m.load(old, now)
	if idOf(&m, "192.0.2.1") == "" {
		t.Error("legacy record got no ID")
	}
}

func TestHostIDIPChangeViaSuccessor(t *testing.T) {
	var h hostTable
	t0 := time.Now()
	h.observe(ptr(arpMsg("192.0.2.1", "00:00:5e:00:53:01")), t0)
	h.observe(ptr(ServiceMsg{Result: &Result{IP: net.ParseIP("192.0.2.1"), Alive: true}}), t0)
	t1 := t0.Add(goneAfter + time.Minute)
	h.observe(ptr(ServiceMsg{DHCP: &netinfo.DHCPEvent{ClientIP: "192.0.2.50", ClientMAC: "00:00:5e:00:53:01"}}), t1)
	var evs []HostEvent
	for i := 0; i < goneMisses; i++ {
		evs = h.probed("192.0.2.1", false, t1)
	}
	if len(evs) != 1 || evs[0].Kind != EventIPChanged || evs[0].New != "192.0.2.50" {
		t.Errorf("events = %+v", evs)
	}
}
