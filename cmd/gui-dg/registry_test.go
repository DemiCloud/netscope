package guidg

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/demicloud/net-scope/internal/netinfo"
	"github.com/demicloud/net-scope/internal/scan"
)

var regT0 = time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC)

func regRes(ip string) scan.Result { return scan.Result{IP: net.ParseIP(ip), Alive: true} }

func TestRegistryEnsureAndSort(t *testing.T) {
	g := newRegistry()
	g.setResult(regRes("192.0.2.10"), regT0)
	g.setResult(regRes("192.0.2.9"), regT0.Add(time.Minute))
	g.setResult(regRes("192.0.2.10"), regT0.Add(time.Hour))
	got := g.ips()
	if len(got) != 2 || got[0] != "192.0.2.9" || got[1] != "192.0.2.10" {
		t.Fatalf("ips = %v", got)
	}
	if e := g.hosts["192.0.2.10"]; !e.FirstSeen.Equal(regT0) || !e.LastSeen.Equal(regT0.Add(time.Hour)) {
		t.Errorf("seen = %v %v", e.FirstSeen, e.LastSeen)
	}
}

func TestRegistryForgetDropsServices(t *testing.T) {
	g := newRegistry()
	g.setResult(regRes("192.0.2.1"), regT0)
	g.setResult(regRes("192.0.2.2"), regT0)
	g.putService(scan.Service{ID: "a", IP: "192.0.2.1"})
	g.putService(scan.Service{ID: "b", IP: "192.0.2.2"})
	g.putService(scan.Service{ID: "a", IP: "192.0.2.1", Name: "x"}) // replaces
	if len(g.svcs) != 2 || g.svcs[0].Name != "x" {
		t.Fatalf("svcs = %+v", g.svcs)
	}
	g.forget("192.0.2.1")
	if _, ok := g.hosts["192.0.2.1"]; ok || len(g.svcs) != 1 || g.svcAt["b"] != 0 {
		t.Errorf("after forget: %v %+v %v", g.hosts, g.svcs, g.svcAt)
	}
	g.putService(scan.Service{ID: "b", IP: "192.0.2.2", Name: "y"})
	if g.svcs[0].Name != "y" {
		t.Error("index not rebuilt")
	}
}

func TestRegistryDHCPKey(t *testing.T) {
	g := newRegistry()
	g.addDHCP(netinfo.DHCPEvent{OfferedIP: "192.0.2.5"}, regT0)
	g.addDHCP(netinfo.DHCPEvent{OfferedIP: "0.0.0.0", ClientIP: "192.0.2.6"}, regT0)
	g.addDHCP(netinfo.DHCPEvent{}, regT0)
	if len(g.hosts) != 2 || len(g.hosts["192.0.2.5"].DHCPEvents) != 1 || len(g.hosts["192.0.2.6"].DHCPEvents) != 1 {
		t.Errorf("hosts = %v", g.ips())
	}
}

func TestMergedDedup(t *testing.T) {
	g := newRegistry()
	r := regRes("192.0.2.1")
	r.Services = []scan.ServiceInfo{{Source: "mdns", Name: "A"}}
	g.setResult(r, regT0)
	g.addService("192.0.2.1", scan.ServiceInfo{Source: "mdns", Name: "A"}, regT0)
	g.addService("192.0.2.1", scan.ServiceInfo{Source: "ssdp", Name: "B"}, regT0)
	m := g.hosts["192.0.2.1"].merged()
	if len(m.Services) != 2 || len(r.Services) != 1 {
		t.Errorf("merged %d, original %d", len(m.Services), len(r.Services))
	}
}

func TestFilterIPs(t *testing.T) {
	g := newRegistry()
	g.setResult(regRes("192.0.2.1"), regT0)
	g.setResult(regRes("198.51.100.2"), regT0)
	g.setHostname("198.51.100.2", "Printer", regT0)
	if got := g.filterIPs("printer"); len(got) != 1 || got[0] != "198.51.100.2" {
		t.Errorf("by name: %v", got)
	}
	if got := g.filterIPs("192.0"); len(got) != 1 || got[0] != "192.0.2.1" {
		t.Errorf("by ip: %v", got)
	}
	if got := g.filterIPs(" "); len(got) != 2 {
		t.Errorf("empty: %v", got)
	}
}

func TestObservations(t *testing.T) {
	g := newRegistry()
	r := regRes("192.0.2.1")
	r.OpenPorts = []int{22}
	r.Banner.SSH = "OpenSSH_9"
	r.OS, r.OSConfidence = "Linux", 80
	g.setResult(r, regT0)
	g.addProbe("192.0.2.1", scan.ProbeResult{Port: 80, Type: "http", Result: ""}, regT0)
	g.addService("192.0.2.1", scan.ServiceInfo{Source: "mdns", Name: `TV\ 1`, Type: "_x._tcp"}, regT0)
	obs := g.hosts["192.0.2.1"].observations()
	var kinds []string
	for _, o := range obs {
		kinds = append(kinds, o.Type)
	}
	want := "Port Banner OS Guess Service http"
	if got := strings.Join(kinds, " "); got != want {
		t.Fatalf("types = %q, want %q", got, want)
	}
	if obs[2].Result != "Linux  (80% confidence)" || obs[3].Result != "TV 1" || obs[4].Result != "no response" {
		t.Errorf("results = %+v", obs)
	}
	if line := obs[0].text(); !strings.HasPrefix(line, "Port ") || !strings.HasSuffix(line, "Open") {
		t.Errorf("text = %q", line)
	}
}

func TestStatusLineAndReport(t *testing.T) {
	g := newRegistry()
	g.addDHCP(netinfo.DHCPEvent{OfferedIP: "192.0.2.7"}, regT0)
	e := g.hosts["192.0.2.7"]
	s := e.statusLine(regT0)
	if !strings.HasPrefix(s, "Passive only") || !strings.Contains(s, "DHCP") {
		t.Errorf("status = %q", s)
	}
	e.Result.OpenPorts = []int{80}
	if !strings.HasPrefix(e.statusLine(regT0), "Port-scanned") {
		t.Error("expected Port-scanned")
	}
	rep := e.report()
	if !strings.Contains(rep, "IP:       192.0.2.7") || !strings.Contains(rep, "Observations") {
		t.Errorf("report = %q", rep)
	}
	if strings.Contains(e.reportWith(nil), "Observations") {
		t.Error("empty observations should omit the section")
	}
}

func TestFPJSON(t *testing.T) {
	r := regRes("192.0.2.1")
	if hasFP(r) {
		t.Error("empty result has no fingerprint")
	}
	r.Banner.SSH = "OpenSSH_9"
	r.SYNProbe.WindowSize = 64240
	if !hasFP(r) {
		t.Error("banner is fingerprint data")
	}
	j := fpJSON(r)
	for _, want := range []string{`"ip": "192.0.2.1"`, `"window_size": 64240`, `"ssh": "OpenSSH_9"`} {
		if !strings.Contains(j, want) {
			t.Errorf("missing %s in %s", want, j)
		}
	}
}

func TestSvcDetailRows(t *testing.T) {
	rows := svcDetailRows(map[string]string{"zeta": "1", "smb_dialect": "3.1.1", "empty": ""})
	if len(rows) != 2 || rows[0] != [2]string{"SMB Dialect", "3.1.1"} || rows[1] != [2]string{"zeta", "1"} {
		t.Errorf("rows = %v", rows)
	}
}

func TestServiceRows(t *testing.T) {
	g := newRegistry()
	g.setResult(regRes("192.0.2.1"), regT0)
	g.setHostname("192.0.2.1", "host.example.com", regT0)
	s := scan.Service{ID: "s1", IP: "192.0.2.1", Port: 443, Name: "https", Confidence: 90,
		Obs: []scan.Observation{{Key: "confidence", Value: "90", Source: "scan"}}}
	cells := g.svcCells(s)
	if cells[0] != "https" || cells[2] != "host.example.com" || cells[3] != "443" || cells[4] != emDash {
		t.Errorf("cells = %v", cells)
	}
	props := g.svcDetailProps(s)
	var joined []string
	for _, kv := range props {
		joined = append(joined, kv[0]+"="+kv[1])
	}
	for _, want := range []string{"Port=443", "Source=Port scan (90% confidence)", "Confidence=90%", "Service ID=s1"} {
		if !strings.Contains(strings.Join(joined, "|"), want) {
			t.Errorf("missing %q in %v", want, joined)
		}
	}
	p0 := scan.Service{ID: "s2", IP: "192.0.2.1", Obs: []scan.Observation{{Source: "mdns"}}}
	if c := g.svcCells(p0); c[0] != emDash || c[3] != "MDNS" {
		t.Errorf("port-0 cells = %v", c)
	}
	if fp := svcFingerprint(s); !strings.Contains(fp, "\n    \"") {
		t.Errorf("fingerprint not 4-space indented: %s", fp)
	}
}

func TestGridRaw(t *testing.T) {
	g := newGrid(nil, "")
	g.upsert("a", []string{"1"}, regT0)
	g.upsert("b", []string{"2"}, regT0)
	g.upsert("c", []string{"3"}, regT0)
	g.setRaw("a", "RA")
	g.setRaw("b", "RA") // same text as a: listed once
	g.setRaw("c", "RC")
	if got := g.rawText([]int{0, 1, 2, 9}); got != "RA\n---\nRC" {
		t.Errorf("rawText = %q", got)
	}
	g.drop(func(c []string) bool { return c[0] == "2" })
	if len(g.rows) != 2 || g.byID["c"] != 1 {
		t.Errorf("drop: %v %v", g.rows, g.byID)
	}
}

func TestIPsIgnoreSilentProbes(t *testing.T) {
	g := newRegistry()
	now := time.Now()
	g.setResult(scan.Result{IP: net.ParseIP("192.0.2.1"), Alive: true}, now)
	g.setResult(scan.Result{IP: net.ParseIP("192.0.2.2")}, now)
	g.setResult(scan.Result{IP: net.ParseIP("192.0.2.3")}, now)
	g.addService("192.0.2.3", scan.ServiceInfo{Source: "mdns", Name: "tv", Type: "_airplay._tcp"}, now)
	g.addService("192.0.2.4", scan.ServiceInfo{Source: "ssdp", Name: "box"}, now)
	if n := len(g.ips()); n != 3 {
		t.Errorf("known = %d, want 3", n)
	}
}

func TestIPsDisplaySensorRecords(t *testing.T) {
	g := newRegistry()
	now := time.Now()
	g.setResult(scan.Result{IP: net.ParseIP("192.0.2.9"), Alive: true}, now) // GUI-side only
	g.setRecord(scan.HostRecord{IP: "192.0.2.5", Hostname: "alice"}, now)
	g.setRecord(scan.HostRecord{IP: "192.0.2.2"}, now)
	got := g.ips()
	if len(got) != 2 || got[0] != "192.0.2.2" || got[1] != "192.0.2.5" {
		t.Fatalf("ips = %v, want the sensor's two records", got)
	}
	if f := g.filterIPs("ali"); len(f) != 1 || f[0] != "192.0.2.5" {
		t.Fatalf("filter by record name = %v", f)
	}
}
