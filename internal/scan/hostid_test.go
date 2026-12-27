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

func twoHosts(t *testing.T) (*hostTable, time.Time) {
	t.Helper()
	var h hostTable
	now := time.Now()
	for _, m := range []ServiceMsg{arpMsg("192.0.2.1", "02:00:00:00:00:01"), arpMsg("192.0.2.2", "02:00:00:00:00:02")} {
		h.observe(&m, now)
	}
	if idOf(&h, "192.0.2.1") == idOf(&h, "192.0.2.2") {
		t.Fatal("setup: devices already merged")
	}
	return &h, now
}

func TestHostManualMergeAndMove(t *testing.T) {
	h, _ := twoHosts(t)
	recs, err := h.merge("192.0.2.1", "192.0.2.2")
	if err != nil || len(recs) != 1 {
		t.Fatalf("merge = %d records, %v", len(recs), err)
	}
	if r := recs[0]; r.IP != "192.0.2.1" || len(r.Addrs) != 2 || len(r.MACs) != 2 {
		t.Errorf("merged entity = %+v", r)
	}
	if idOf(h, "192.0.2.1") != idOf(h, "192.0.2.2") || !h.hosts["192.0.2.1"].Manual {
		t.Error("manual merge did not join the devices")
	}
	moved, err := h.move("192.0.2.2", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(moved) != 2 || len(moved[0].Addrs) != 1 || len(moved[1].Addrs) != 1 {
		t.Errorf("move should re-emit both devices, got %+v", moved)
	}
	if idOf(h, "192.0.2.1") == idOf(h, "192.0.2.2") {
		t.Error("move to a new device left the address on the old one")
	}
	if _, err := h.merge("192.0.2.1", "192.0.2.9"); err == nil {
		t.Error("merge with an unknown address succeeded")
	}
}

func TestHostSeparationSurvivesEvidence(t *testing.T) {
	var h hostTable
	now := time.Now()
	for _, m := range []ServiceMsg{arpMsg("192.0.2.1", "00:00:5e:00:53:01"), arpMsg("192.0.2.2", "00:00:5e:00:53:01")} {
		h.observe(&m, now)
	}
	if idOf(&h, "192.0.2.1") != idOf(&h, "192.0.2.2") {
		t.Fatal("setup: the shared global MAC did not link the addresses")
	}
	if _, err := h.move("192.0.2.2", ""); err != nil {
		t.Fatal(err)
	}
	m := arpMsg("192.0.2.2", "00:00:5e:00:53:01") // the same evidence again
	h.observe(&m, now.Add(time.Minute))
	m = arpMsg("192.0.2.1", "00:00:5e:00:53:01")
	h.observe(&m, now.Add(time.Minute))
	if idOf(&h, "192.0.2.1") == idOf(&h, "192.0.2.2") {
		t.Error("the matcher re-merged devices the user separated")
	}
}

func TestHostClearOverrideReturnsToMatcher(t *testing.T) {
	var h hostTable
	now := time.Now()
	for _, m := range []ServiceMsg{arpMsg("192.0.2.1", "00:00:5e:00:53:01"), arpMsg("192.0.2.2", "00:00:5e:00:53:01")} {
		h.observe(&m, now)
	}
	h.move("192.0.2.2", "")
	if _, err := h.clearOverride("192.0.2.2"); err != nil {
		t.Fatal(err)
	}
	r := h.hosts["192.0.2.2"]
	if r.Manual || len(r.Apart) != 0 || idOf(&h, "192.0.2.1") != r.ID {
		t.Errorf("after clear: manual=%v apart=%v ids %q/%q", r.Manual, r.Apart, idOf(&h, "192.0.2.1"), r.ID)
	}
}

func TestHostViaRecordsWhyLinked(t *testing.T) {
	var h hostTable
	now := time.Now()
	for _, m := range []ServiceMsg{arpMsg("192.0.2.1", "00:00:5e:00:53:01"), arpMsg("192.0.2.2", "00:00:5e:00:53:01")} {
		h.observe(&m, now)
	}
	via := h.hosts["192.0.2.2"].Via
	if len(via) != 1 || via[0] != "mac:00:00:5e:00:53:01" {
		t.Errorf("Via = %v, want the shared MAC", via)
	}
}

func TestHostOverridePersists(t *testing.T) {
	h, now := twoHosts(t)
	h.merge("192.0.2.1", "192.0.2.2")
	h.move("192.0.2.2", "")
	var g hostTable
	g.load(h.export(), now)
	r := g.hosts["192.0.2.2"]
	if !r.Manual || len(r.Apart) != 1 || r.ID == g.hosts["192.0.2.1"].ID {
		t.Errorf("override lost on reload: manual=%v apart=%v", r.Manual, r.Apart)
	}
}

func TestHostEditCommands(t *testing.T) {
	e := NewEngine(EngineOptions{Daemon: true})
	for _, c := range []string{"host-merge", "host-move", "host-clear-override"} {
		if got := e.authorize(c); got != "" {
			t.Errorf("authorize(%s) = %q", c, got)
		}
	}
	if !hasCap(capabilities(), "host-identity") {
		t.Error("host-identity capability missing")
	}
	if _, err := e.hostEdit(ServiceCmd{Cmd: "host-move", HostIP: "192.0.2.1"}); err == nil {
		t.Error("move of an unknown address succeeded")
	}
}

func TestHostEditEvent(t *testing.T) {
	recs := []HostRecord{{IP: "192.0.2.1", MAC: "00:00:5e:00:53:01"}}
	ev, ok := hostEditEvent(ServiceCmd{Cmd: "host-move", HostIP: "192.0.2.1"}, recs, time.Now())
	if !ok || ev.Kind != EventHostSplit || ev.MAC != "00:00:5e:00:53:01" || ev.Detail != "by user" {
		t.Errorf("split event = %+v, %v", ev, ok)
	}
	if ev, ok = hostEditEvent(ServiceCmd{Cmd: "host-merge", HostIP: "192.0.2.1", HostTo: "192.0.2.2"}, recs, time.Now()); !ok || ev.Kind != EventHostMerged || ev.New != "192.0.2.2" {
		t.Errorf("merge event = %+v, %v", ev, ok)
	}
	if _, ok = hostEditEvent(ServiceCmd{Cmd: "host-clear-override", HostIP: "192.0.2.1"}, recs, time.Now()); ok {
		t.Error("clearing an override logged an event")
	}
}

func TestHostEntityMergesAddressesOfOneDevice(t *testing.T) {
	var h hostTable
	now := time.Now()
	m := arpMsg("192.0.2.9", "00:00:5e:00:53:01")
	h.observe(&m, now)
	m = arpMsg("192.0.2.5", "00:00:5e:00:53:01") // same MAC: same device
	recs := h.observe(&m, now.Add(time.Second))
	if len(recs) != 1 || recs[0].IP != "192.0.2.5" || len(recs[0].Addrs) != 2 || recs[0].Addrs[1] != "192.0.2.9" {
		t.Fatalf("entity = %+v", recs)
	}
	if snap := h.snapshot(); len(snap) != 1 || len(snap[0].MACs) != 1 {
		t.Errorf("snapshot = %+v, want one entity", snap)
	}
}

func ndpNA(target, mac string) ServiceMsg {
	return ServiceMsg{NDP: &netinfo.NDPEvent{Kind: "NA", SrcMAC: mac, SrcIP: target, Target: target}}
}

func TestHostIPv6JoinsEntityOfItsMAC(t *testing.T) {
	var h hostTable
	now := time.Now()
	h.init(now)
	h.learnUntil = now.Add(-time.Hour) // events are live
	h.observeEv(ptr(arpMsg("192.0.2.9", "00:00:5e:00:53:01")), now, nil)
	_, evs := h.observeEv(ptr(ndpNA("2001:db8::9", "00:00:5e:00:53:01")), now, nil)
	if h.hosts["2001:db8::9"] == nil {
		t.Fatal("IPv6 address from NDP has no host record")
	}
	if idOf(&h, "192.0.2.9") != idOf(&h, "2001:db8::9") {
		t.Errorf("IPv6 did not join the IPv4's entity: %q %q", idOf(&h, "192.0.2.9"), idOf(&h, "2001:db8::9"))
	}
	for _, e := range evs {
		if e.Kind == EventNewDevice {
			t.Errorf("IPv6 of a known device reported as new: %+v", e)
		}
	}
}

func TestHostRandomisedMACLinksAcrossFamilies(t *testing.T) {
	var h hostTable
	now := time.Now()
	h.observe(ptr(arpMsg("192.0.2.9", "02:00:5e:00:53:fa")), now)
	h.observe(ptr(ndpNA("fe80::26", "02:00:5e:00:53:fa")), now)
	if idOf(&h, "192.0.2.9") == "" || idOf(&h, "192.0.2.9") != idOf(&h, "fe80::26") {
		t.Errorf("randomised MAC did not join v4 and v6: %q %q", idOf(&h, "192.0.2.9"), idOf(&h, "fe80::26"))
	}
}

func mdnsMsg(ip, name, typ string) ServiceMsg {
	return ServiceMsg{BcastIP: ip, BcastSvc: &ServiceInfo{Source: "mdns", Name: name, Type: typ}}
}

func TestHostMDNSInstanceLinksAddresses(t *testing.T) {
	var h hostTable
	now := time.Now()
	for _, m := range []ServiceMsg{
		mdnsMsg("192.0.2.17", "Marantz CINEMA 50", "_airplay._tcp"),
		mdnsMsg("fd00::1", "Marantz CINEMA 50", "_airplay._tcp"),
		mdnsMsg("fe80::1", "marantz cinema 50", "_airplay._tcp"),
		mdnsMsg("192.0.2.18", "Other", "_airplay._tcp"),
	} {
		h.observe(&m, now)
	}
	if id := idOf(&h, "192.0.2.17"); id == "" || id != idOf(&h, "fd00::1") || id != idOf(&h, "fe80::1") {
		t.Errorf("one mDNS instance split across addresses: %q %q %q", idOf(&h, "192.0.2.17"), idOf(&h, "fd00::1"), idOf(&h, "fe80::1"))
	}
	if idOf(&h, "192.0.2.17") == idOf(&h, "192.0.2.18") {
		t.Error("different instances merged")
	}
}

func TestHostGroupMACIsNotAHost(t *testing.T) {
	var h hostTable
	h.observe(ptr(arpMsg("192.0.2.255", "ff:ff:ff:ff:ff:ff")), time.Now())
	if h.hosts["192.0.2.255"] != nil {
		t.Error("broadcast MAC produced a host record")
	}
}

func TestHostIPv6OnlyDeviceIsListed(t *testing.T) {
	var h hostTable
	now := time.Now()
	recs := h.observe(ptr(ndpNA("2001:db8::7", "00:00:5e:00:53:07")), now)
	if len(recs) == 0 || recs[0].IP != "2001:db8::7" || recs[0].MAC == "" {
		t.Errorf("IPv6-only host not recorded: %+v", recs)
	}
}
