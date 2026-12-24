package guidg

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/DemiCloud/DemiGlass/ui"

	"github.com/demicloud/net-scope/internal/netinfo"
	"github.com/demicloud/net-scope/internal/scan"
)

func statusTestWindow() *window {
	w := &window{svc: &Service{}, tl: newTimeline()}
	w.local = w.svc
	w.issues = newGrid([]ui.Column{{Title: "S"}}, "")
	w.changesG = newGrid([]ui.Column{{Title: "S"}}, "")
	w.ifs = []netinfo.InterfaceEntry{
		{Name: "lo", Type: "loopback", State: "up", Addrs4: []string{"127.0.0.1/8"}},
		{Name: "docker0", Type: "virtual", State: "up", Addrs4: []string{"172.17.0.1/16"}},
		{Name: "wlan0", Type: "wifi", State: "up", Addrs4: []string{"192.0.2.10/24"}, Gateway4: "192.0.2.1",
			DNSServers: []string{"192.0.2.1"}},
	}
	w.subnets = []string{"192.0.2.0/24"}
	return w
}

func cardText(c dashCard) string {
	var b strings.Builder
	for _, l := range c.lines {
		b.WriteString(l.label + "=" + l.value + "\n")
	}
	return b.String()
}

func TestPrimaryInterfacePrefersGateway(t *testing.T) {
	w := statusTestWindow()
	if e := primaryInterface(w.ifs); e == nil || e.Name != "wlan0" {
		t.Fatalf("got %+v, want wlan0", e)
	}
	if primaryInterface(nil) != nil {
		t.Fatal("no interfaces must give nil")
	}
}

func TestNetworkCard(t *testing.T) {
	got := cardText(statusTestWindow().networkCard())
	for _, s := range []string{"Connection=Wi-Fi", "Local IP=192.0.2.10", "Subnet=192.0.2.0/24", "Gateway=192.0.2.1"} {
		if !strings.Contains(got, s) {
			t.Errorf("missing %q in:\n%s", s, got)
		}
	}
	w := statusTestWindow()
	w.ifs = nil
	if c := w.networkCard(); len(c.lines) != 1 || !c.lines[0].bad {
		t.Errorf("no network: %+v", c.lines)
	}
}

func TestSensorCardAndTiles(t *testing.T) {
	w := statusTestWindow()
	got := cardText(w.sensorCard())
	for _, s := range []string{"Sensor=This Computer", "Status=Offline", "Location=Local", "Privileges=Standard"} {
		if !strings.Contains(got, s) {
			t.Errorf("missing %q in:\n%s", s, got)
		}
	}
	w.hosts = []scan.Result{{Alive: true}, {Alive: false}}
	w.reg = newRegistry()
	now := time.Now()
	w.reg.setResult(scan.Result{IP: net.ParseIP("192.0.2.1"), Alive: true}, now)
	w.reg.setResult(scan.Result{IP: net.ParseIP("192.0.2.2")}, now)
	w.reg.addService("192.0.2.9", scan.ServiceInfo{Source: "ssdp", Name: "box"}, now)
	tiles := w.dashTiles()
	w.sensorHosts = 40
	if w.dashTiles()[0].value != "40" {
		t.Errorf("sensor count not shown: %+v", w.dashTiles()[0])
	}
	w.sensorHosts = 0
	if tiles[0].value != "2" || tiles[0].delta != "" {
		t.Errorf("hosts tile = %+v", tiles[0])
	}
}

func TestStatusViewDraws(t *testing.T) {
	w := statusTestWindow()
	s := ui.NewSim(ui.Config{Root: &statusView{w: w}}, 900, 500)
	s.Frame()
	for _, want := range []string{"Hosts Discovered", "Sensor", "Network", "Passive Listeners", "192.0.2.10"} {
		if !s.Has(want) {
			t.Errorf("missing %q on the Status tab", want)
		}
	}
}
