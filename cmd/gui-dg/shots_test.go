package guidg

import (
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/DemiCloud/DemiGlass/ui"
	"github.com/demicloud/netscope/internal/config"
	"github.com/demicloud/netscope/internal/netinfo"
	"github.com/demicloud/netscope/internal/scan"
)

// demoWindow is a window filled with made-up hosts on 192.0.2.0/24, for the
// README screenshots.
func demoWindow() *window {
	svc := &Service{enc: json.NewEncoder(io.Discard)}
	w := &window{svc: svc, byIP: map[string]int{}, reg: newRegistry(), version: "v0.3.1",
		status: "Ready", listener: listenerMsg("Listening")}
	w.local = w.svc
	w.buildPages(config.State{ActiveView: "status"})
	w.menu.Menus = w.menus()
	w.ifs = []netinfo.InterfaceEntry{
		{Name: "eth0", Type: "ethernet", State: "up", Addrs4: []string{"192.0.2.10/24"}, Gateway4: "192.0.2.1", DNSServers: []string{"192.0.2.1"}},
		{Name: "lo", Type: "loopback", State: "up", Addrs4: []string{"127.0.0.1/8"}},
	}
	w.subnets = []string{"192.0.2.0/24"}

	class := func(c string, p scan.Provenance) scan.DeviceIdentity {
		return scan.DeviceIdentity{Class: scan.IdentField{Value: c, Provenance: p}}
	}
	hosts := []scan.Result{
		{IP: net.ParseIP("192.0.2.1"), Hostname: "gateway.example.com", Vendor: "Example Networks", IsGateway: true, OpenPorts: []int{53, 80, 443}, Device: class(scan.ClassRouter, scan.Confirmed)},
		{IP: net.ParseIP("192.0.2.10"), Hostname: "workstation.example.com", OpenPorts: []int{22}, Device: class(scan.ClassLinuxHost, scan.Confirmed)},
		{IP: net.ParseIP("192.0.2.20"), Hostname: "printer.example.com", Vendor: "Example Print", OpenPorts: []int{80, 631, 9100}, Device: class(scan.ClassPrinter, scan.Confirmed)},
		{IP: net.ParseIP("192.0.2.21"), Hostname: "nas.example.com", OpenPorts: []int{22, 445}, Device: class(scan.ClassNAS, scan.Inferred)},
		{IP: net.ParseIP("192.0.2.30"), Hostname: "laptop.example.com", OpenPorts: []int{445}, Device: class(scan.ClassWindowsPC, scan.Inferred)},
		{IP: net.ParseIP("192.0.2.31"), Hostname: "phone.example.com", Device: class(scan.ClassPhone, scan.Inferred)},
		{IP: net.ParseIP("192.0.2.40"), Hostname: "camera.example.com", OpenPorts: []int{554}, Device: class(scan.ClassCamera, scan.Inferred)},
		{IP: net.ParseIP("192.0.2.41"), Hostname: "tv.example.com", Device: class(scan.ClassSmartTV, scan.Inferred)},
		{IP: net.ParseIP("192.0.2.50"), Device: class(scan.ClassIoT, scan.Inferred)},
	}
	t0 := time.Now().Add(-9 * time.Minute)
	for i, r := range hosts {
		r.Alive = true
		at := t0.Add(time.Duration(i) * 40 * time.Second)
		w.putHost(r)
		w.reg.setResult(r, at)
		w.tl.hostSeen(r, at)
		w.hostRecord(scan.HostRecord{IP: r.IP.String(), Hostname: r.Hostname, Vendor: r.Vendor, Alive: true, Sources: []string{"scan", "arp"}, FirstSeen: at, LastSeen: at}, at)
	}
	w.tl.add(t0.Add(5*time.Minute), tlService, "192.0.2.20", "ipp on 631 (printer.example.com)")
	w.tl.add(t0.Add(6*time.Minute), tlDHCP, "192.0.2.31", "Lease acquired by phone.example.com")
	w.tl.add(t0.Add(7*time.Minute), tlChange, "192.0.2.50", "New device: IoT device")
	w.tl.add(t0.Add(8*time.Minute), tlServiceUp, "192.0.2.21", "smb on 445")
	return w
}

func (w *window) selectTab(key string) {
	for i, p := range w.pages {
		if p.key == key {
			w.tabs.Selected = i
		}
	}
	w.flush()
}

// TestShots writes README screenshots into $SHOTS_DIR; it does nothing when
// the variable is unset (make screenshots sets it).
func TestShots(t *testing.T) {
	dir := os.Getenv("SHOTS_DIR")
	if dir == "" {
		t.Skip("SHOTS_DIR not set")
	}
	tabs := []string{"status", "timeline", "topology", "hostdb"}

	w := demoWindow()
	sim := ui.NewSim(ui.Config{Root: w}, 1100, 640)
	w.app = sim.App()
	for _, tab := range tabs {
		w.selectTab(tab)
		for i := 0; i < 300; i++ { // let the topology layout settle
			sim.Frame()
		}
		if err := sim.PNG(filepath.Join(dir, "gui-"+tab+".png")); err != nil {
			t.Fatal(err)
		}
	}

	w = demoWindow()
	cs := ui.NewCellSim(ui.Config{Root: w}, 120, 34)
	w.app = cs.App()
	for _, tab := range tabs {
		w.selectTab(tab)
		for i := 0; i < 300; i++ { // let the topology layout settle
			cs.Frame()
		}
		if err := cs.PNG(filepath.Join(dir, "tui-"+tab+".png")); err != nil {
			t.Fatal(err)
		}
	}
}
