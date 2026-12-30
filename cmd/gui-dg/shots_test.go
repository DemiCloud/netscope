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
	w := &window{svc: svc, byIP: map[string]int{}, reg: newRegistry(), version: "v0.4.0",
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
		r.MAC = net.HardwareAddr{0x00, 0x00, 0x5e, 0x00, 0x53, byte(i + 1)}
		at := t0.Add(time.Duration(i) * 40 * time.Second)
		w.putHost(r)
		w.reg.setResult(r, at)
		w.tl.hostSeen(r, at)
		w.hostRecord(scan.HostRecord{IP: r.IP.String(), Hostname: r.Hostname, Vendor: r.Vendor, MAC: r.MAC.String(), Alive: true, Sources: []string{"scan", "arp"}, FirstSeen: at, LastSeen: at}, at)
	}
	ad := netinfo.L2DiscEvent{Protocol: "LLDP", SrcMAC: "00:00:5e:00:53:fe", Device: "switch.example.com", PortID: "Gi1/0/5", Capabilities: []string{"Bridge"}, TTL: 3600}
	w.reg.addL2Disc(ad, time.Now())
	w.neighbors.upsert(neighborID(&ad), neighborCells(&ad), time.Now())
	for _, s := range []scan.Service{
		{IP: "192.0.2.1", Port: 443, Name: "https", Version: "nginx"},
		{IP: "192.0.2.1", Port: 53, Proto: "udp", Name: "dns"},
		{IP: "192.0.2.10", Port: 22, Name: "ssh", Version: "OpenSSH"},
		{IP: "192.0.2.20", Port: 631, Name: "ipp"},
		{IP: "192.0.2.21", Port: 445, Name: "smb"},
		{IP: "192.0.2.21", Port: 22, Name: "ssh", Version: "OpenSSH"},
		{IP: "192.0.2.40", Port: 554, Name: "rtsp"},
	} {
		s.FirstSeen, s.LastSeen = t0, t0.Add(time.Minute)
		w.onMsg(w.svc, scan.ServiceMsg{SvcUpdate: &s})
	}
	// Three DHCP exchanges: a new lease and two renewals.
	for i, c := range []struct {
		host, ip string
		n        byte
		types    []netinfo.DHCPMsgType
	}{
		{"phone.example.com", "192.0.2.31", 6, []netinfo.DHCPMsgType{netinfo.DHCPDiscover, netinfo.DHCPOffer, netinfo.DHCPRequest, netinfo.DHCPAck}},
		{"laptop.example.com", "192.0.2.30", 5, []netinfo.DHCPMsgType{netinfo.DHCPRequest, netinfo.DHCPAck}},
		{"tv.example.com", "192.0.2.41", 8, []netinfo.DHCPMsgType{netinfo.DHCPRequest, netinfo.DHCPAck}},
	} {
		for j, typ := range c.types {
			e := netinfo.DHCPEvent{Time: t0.Add(time.Duration(i)*time.Minute + time.Duration(j)*time.Second),
				Type: typ, XID: uint32(i + 1), ClientMAC: net.HardwareAddr{0x00, 0x00, 0x5e, 0x00, 0x53, c.n}.String(),
				ClientIP: "0.0.0.0", Hostname: c.host}
			switch typ {
			case netinfo.DHCPOffer, netinfo.DHCPAck:
				e.OfferedIP, e.ServerIP, e.Hostname = c.ip, "192.0.2.1", ""
			default:
				e.RequestedIP = c.ip
			}
			w.onMsg(w.svc, scan.ServiceMsg{DHCP: &e})
		}
	}
	w.tl.add(t0.Add(5*time.Minute), tlService, "192.0.2.20", "ipp on 631 (printer.example.com)")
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
	tabs := []string{"status", "timeline", "topology", "hostdb", "services", "dhcp"}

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

	for _, d := range demoDialogs {
		w := demoWindow()
		var dlg *ui.Sim
		w.newWindow = func(cfg ui.Config) (*ui.App, error) {
			dlg = ui.NewSim(cfg, int(cfg.Size.W), int(cfg.Size.H))
			return dlg.App(), nil
		}
		d.open(w)
		for _, m := range d.msgs {
			w.onMsg(w.svc, m)
		}
		for i := 0; i < 10; i++ {
			time.Sleep(40 * time.Millisecond) // the table refreshes on a timer
			dlg.Frame()
		}
		if err := dlg.PNG(filepath.Join(dir, d.file+".png")); err != nil {
			t.Fatal(err)
		}
	}
}

// demoDialogs are the dialog screenshots: how to open each, and what the
// sensor answers.
var demoDialogs = []struct {
	file string
	open func(*window)
	msgs []scan.ServiceMsg
}{
	{"gui-dhcptest", func(w *window) { w.openDHCPTest(w.svc) }, []scan.ServiceMsg{
		{DHCPServer: &netinfo.DHCPEvent{ServerIP: "192.0.2.1", OfferedIP: "192.0.2.101", SubnetMask: "255.255.255.0",
			Routers: []string{"192.0.2.1"}, DNS: []string{"192.0.2.1"}, LeaseSecs: 86400, Iface: "eth0"}},
		{DHCPServer: &netinfo.DHCPEvent{ServerIP: "192.0.2.66", OfferedIP: "192.0.2.200", SubnetMask: "255.255.255.0",
			Routers: []string{"192.0.2.66"}, DNS: []string{"192.0.2.66"}, LeaseSecs: 3600, Iface: "eth0"}},
		{DHCPTestDone: true},
	}},
	{"gui-security", func(w *window) { w.openHardening(w.svc) }, []scan.ServiceMsg{
		{HardeningEntry: &netinfo.HardeningCheck{Title: "IP forwarding", Status: "pass", Detail: "disabled"}},
		{HardeningEntry: &netinfo.HardeningCheck{Title: "ICMP redirects", Status: "warn", Detail: "accepted", Hint: "Set net.ipv4.conf.all.accept_redirects=0"}},
		{HardeningEntry: &netinfo.HardeningCheck{Title: "TCP SYN cookies", Status: "pass", Detail: "enabled"}},
		{HardeningEntry: &netinfo.HardeningCheck{Title: "Source routing", Status: "pass", Detail: "rejected"}},
		{HardeningSnapDone: true},
	}},
}
