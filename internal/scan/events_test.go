package scan

import (
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/demicloud/net-scope/internal/netinfo"
)

func scanMsg(ip, mac string, ports ...int) *ServiceMsg {
	hw, _ := net.ParseMAC(mac)
	return &ServiceMsg{Result: &Result{IP: net.ParseIP(ip), MAC: hw, Alive: true, OpenPorts: ports}}
}

func kinds(evs []HostEvent) []EventKind {
	var k []EventKind
	for _, e := range evs {
		k = append(k, e.Kind)
	}
	return k
}

func TestLearningWindowSilencesNewDevices(t *testing.T) {
	var ht hostTable
	t0 := time.Now()
	_, evs := ht.observeEv(scanMsg("192.0.2.10", "aa:bb:cc:00:00:01"), t0, nil)
	if len(evs) != 0 {
		t.Fatalf("learning window: got %v", kinds(evs))
	}
	_, evs = ht.observeEv(scanMsg("192.0.2.11", "aa:bb:cc:00:00:02"), t0.Add(learnWindow+time.Second), nil)
	if len(evs) != 1 || evs[0].Kind != EventNewDevice {
		t.Fatalf("after window: got %v", kinds(evs))
	}
}

func TestSameMACAtNewIPIsNotNewDevice(t *testing.T) {
	var ht hostTable
	t0 := time.Now()
	ht.observeEv(scanMsg("192.0.2.10", "aa:bb:cc:00:00:01"), t0, nil)
	_, evs := ht.observeEv(scanMsg("192.0.2.20", "AA-BB-CC-00-00-01"), t0.Add(time.Hour), nil)
	for _, e := range evs {
		if e.Kind == EventNewDevice {
			t.Fatal("known MAC at a new IP reported as new device")
		}
	}
}

func TestMACChangeDeduped(t *testing.T) {
	var ht hostTable
	t0 := time.Now()
	ht.observeEv(scanMsg("192.0.2.10", "aa:bb:cc:00:00:01"), t0, nil)
	_, evs := ht.observeEv(scanMsg("192.0.2.10", "aa:bb:cc:00:00:99"), t0.Add(time.Minute), nil)
	if len(evs) != 1 || evs[0].Kind != EventMACChanged || evs[0].Old != "aa:bb:cc:00:00:01" {
		t.Fatalf("got %+v", evs)
	}
	_, evs = ht.observeEv(scanMsg("192.0.2.10", "aa:bb:cc:00:00:01"), t0.Add(2*time.Minute), nil)
	_, evs = ht.observeEv(scanMsg("192.0.2.10", "aa:bb:cc:00:00:99"), t0.Add(3*time.Minute), nil)
	for _, e := range evs {
		if e.Kind == EventMACChanged && e.Old == "aa:bb:cc:00:00:01" && e.New == "aa:bb:cc:00:00:99" {
			t.Fatal("repeat flip not deduped")
		}
	}
}

func TestServiceDiffAndCoverage(t *testing.T) {
	var ht hostTable
	t0 := time.Now()
	_, evs := ht.observeEv(scanMsg("192.0.2.10", "aa:bb:cc:00:00:01", 22, 80), t0, nil)
	if len(evs) != 0 {
		t.Fatalf("baseline scan emitted %v", kinds(evs))
	}
	// Port 80 gone but not covered: no event. Port 443 appears.
	cover := func(p int) bool { return p != 80 }
	_, evs = ht.observeEv(scanMsg("192.0.2.10", "aa:bb:cc:00:00:01", 22, 443), t0.Add(time.Minute), cover)
	if len(evs) != 1 || evs[0].Kind != EventServiceUp || evs[0].Port != 443 {
		t.Fatalf("got %+v", evs)
	}
	// Port 22 gone and covered.
	_, evs = ht.observeEv(scanMsg("192.0.2.10", "aa:bb:cc:00:00:01", 443), t0.Add(2*time.Minute), cover)
	if len(evs) != 1 || evs[0].Kind != EventServiceDown || evs[0].Port != 22 {
		t.Fatalf("got %+v", evs)
	}
}

func TestGoneNeedsProbesAndComesBack(t *testing.T) {
	var ht hostTable
	t0 := time.Now()
	ht.observeEv(scanMsg("192.0.2.10", "aa:bb:cc:00:00:01"), t0, nil)
	later := t0.Add(goneAfter + time.Minute)
	if q := ht.quiet(later); len(q) != 1 {
		t.Fatalf("quiet = %v", q)
	}
	if evs := ht.probed("192.0.2.10", false, later); len(evs) != 0 {
		t.Fatalf("one miss declared gone: %v", kinds(evs))
	}
	evs := ht.probed("192.0.2.10", false, later.Add(time.Minute))
	if len(evs) != 1 || evs[0].Kind != EventDeviceGone {
		t.Fatalf("got %v", kinds(evs))
	}
	_, evs = ht.observeEv(scanMsg("192.0.2.10", "aa:bb:cc:00:00:01"), later.Add(time.Hour), nil)
	if len(evs) == 0 || evs[0].Kind != EventDeviceBack {
		t.Fatalf("got %v", kinds(evs))
	}
}

func TestARPDoesNotKeepHostAlive(t *testing.T) {
	var ht hostTable
	t0 := time.Now()
	ht.observeEv(scanMsg("192.0.2.10", "aa:bb:cc:00:00:01"), t0, nil)
	later := t0.Add(goneAfter + time.Minute)
	ht.observeEv(&ServiceMsg{ARPEntry: &netinfo.ARPResult{IP: "192.0.2.10", MAC: "aa:bb:cc:00:00:01"}}, later, nil)
	if q := ht.quiet(later); len(q) != 1 {
		t.Fatalf("stale ARP refreshed liveness: %v", q)
	}
}

func TestDiffIfStates(t *testing.T) {
	old := map[string]ifState{"eth0": {Addrs: []string{"192.0.2.5"}, Gateway: "192.0.2.1"}}
	cur := map[string]ifState{"eth0": {Addrs: []string{"192.0.2.6"}, Gateway: "192.0.2.254"}, "wlan0": {Addrs: []string{"198.51.100.2"}}}
	evs := diffIfStates(old, cur, time.Now())
	if len(evs) != 2 {
		t.Fatalf("got %+v", evs)
	}
	if len(diffIfStates(old, old, time.Now())) != 0 {
		t.Fatal("identical baselines produced events")
	}
}

func TestEventLogPersistence(t *testing.T) {
	dir := t.TempDir()
	l, err := newEventLog(dir, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	a := l.add(HostEvent{Kind: EventNewDevice, IP: "192.0.2.10", MAC: "aa:bb:cc:00:00:01"})
	b := l.add(HostEvent{Kind: EventServiceUp, IP: "192.0.2.11", Port: 22})
	if b.ID <= a.ID {
		t.Fatal("IDs not increasing")
	}
	l.close()
	l, err = newEventLog(dir, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer l.close()
	if got := l.query(time.Time{}, "", ""); len(got) != 2 {
		t.Fatalf("reload: %d events", len(got))
	}
	if got := l.query(time.Time{}, "192.0.2.11", ""); len(got) != 1 || got[0].Port != 22 {
		t.Fatalf("ip filter: %+v", got)
	}
	if got := l.query(time.Time{}, "", "AA-BB-CC-00-00-01"); len(got) != 1 {
		t.Fatalf("mac filter: %+v", got)
	}
	if !l.persistent() {
		t.Fatal("not persistent")
	}
}

func TestMemoryLogWritesNothing(t *testing.T) {
	l, err := newEventLog("", 0)
	if err != nil || l.persistent() {
		t.Fatalf("err=%v persistent=%v", err, l.persistent())
	}
	l.add(HostEvent{Kind: EventNewDevice, IP: "192.0.2.1"})
	if len(l.query(time.Time{}, "", "")) != 1 {
		t.Fatal("memory ring lost event")
	}
}

func TestStateRoundTripSkipsLearning(t *testing.T) {
	dir := t.TempDir()
	var ht hostTable
	t0 := time.Now()
	ht.observeEv(scanMsg("192.0.2.10", "aa:bb:cc:00:00:01", 22), t0, nil)
	if err := saveState(dir, persistedState{Hosts: ht.export()}); err != nil {
		t.Fatal(err)
	}
	ps, ok := loadState(filepath.Clean(dir))
	if !ok {
		t.Fatal("no state")
	}
	var h2 hostTable
	now := time.Now()
	h2.load(ps.Hosts, now)
	_, evs := h2.observeEv(scanMsg("192.0.2.30", "aa:bb:cc:00:00:03"), now.Add(time.Second), nil)
	if len(evs) != 1 || evs[0].Kind != EventNewDevice {
		t.Fatalf("restored table should detect new device immediately: %v", kinds(evs))
	}
	_, evs = h2.observeEv(scanMsg("192.0.2.10", "aa:bb:cc:00:00:01", 22, 80), now.Add(time.Minute), nil)
	if len(evs) != 1 || evs[0].Kind != EventServiceUp {
		t.Fatalf("restored port baseline lost: %v", kinds(evs))
	}
}
