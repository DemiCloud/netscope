package guidg

import (
	"testing"
	"time"

	"github.com/demicloud/netscope/internal/scan"
)

func TestHostsTabShowsSensorRecords(t *testing.T) {
	w := statusTestWindow()
	w.reg = newRegistry()
	w.hostDB = hostDBGrid(w)
	w.hostsTable = newGrid(nil, "").t
	w.svcs = newGrid(nil, "")
	now := time.Now()
	w.hostRecord(scan.HostRecord{IP: "192.0.2.5", Hostname: "alice", Alive: true, Sources: []string{"scan", "arp"}}, now)
	w.hostRecord(scan.HostRecord{IP: "192.0.2.5", Hostname: "alice", Alive: true, Sources: []string{"scan", "arp", "dhcp"}}, now)
	w.hostRecord(scan.HostRecord{IP: "192.0.2.2"}, now)
	if len(w.hostDB.rows) != 2 {
		t.Fatalf("rows = %d, want one per host", len(w.hostDB.rows))
	}
	if got := w.hostDB.rows[0].cells[8]; got != "scan, arp, dhcp" {
		t.Errorf("sources = %q", got)
	}
	if n := len(w.reg.ips()); n != 2 {
		t.Errorf("registry lists %d hosts, want 2", n)
	}
	w.forgetHosts([]string{"192.0.2.5"})
	if len(w.hostDB.rows) != 1 || len(w.reg.ips()) != 1 {
		t.Errorf("forget left %d rows, %d hosts", len(w.hostDB.rows), len(w.reg.ips()))
	}
}

func TestHostRetiredDropsPrimaryAddress(t *testing.T) {
	w := statusTestWindow()
	w.reg = newRegistry()
	w.hostDB = hostDBGrid(w)
	w.hostsTable = newGrid(nil, "").t
	w.svcs = newGrid(nil, "")
	now := time.Now()
	w.hostRecord(scan.HostRecord{IP: "2001:db8::1", ID: "dev1", Addrs: []string{"2001:db8::1", "2001:db8::2"}}, now)
	if len(w.hostDB.rows) != 1 {
		t.Fatalf("rows = %d, want 1", len(w.hostDB.rows))
	}
	// The sensor retires the lowest address, then sends the device again.
	w.hostRetired([]string{"2001:db8::1"})
	w.hostRecord(scan.HostRecord{IP: "2001:db8::2", ID: "dev1", Addrs: []string{"2001:db8::2"}}, now)
	if len(w.hostDB.rows) != 1 || w.hostDB.rows[0].cells[0] != "2001:db8::2" {
		t.Fatalf("rows = %v, want one row at 2001:db8::2", w.hostDB.rows)
	}
	if ips := w.reg.ips(); len(ips) != 1 || ips[0] != "2001:db8::2" {
		t.Errorf("registry lists %v", ips)
	}
}

func TestHostsTabCollapsesAddressesOfOneDevice(t *testing.T) {
	w := statusTestWindow()
	w.reg = newRegistry()
	w.hostDB = hostDBGrid(w)
	w.hostsTable = newGrid(nil, "").t
	w.svcs = newGrid(nil, "")
	now := time.Now()
	w.hostRecord(scan.HostRecord{IP: "192.0.2.9", ID: "dev1", MAC: "00:00:5e:00:53:02", Sources: []string{"arp"}}, now)
	// The sensor then links the addresses and sends the device as one entity.
	w.hostRecord(scan.HostRecord{IP: "192.0.2.5", ID: "dev1", Addrs: []string{"192.0.2.5", "192.0.2.9"},
		MAC: "00:00:5e:00:53:01", MACs: []string{"00:00:5e:00:53:01", "00:00:5e:00:53:02"},
		Hostname: "alice", Sources: []string{"arp", "dhcp"},
		Iface: "eth0.10", Subnet: "192.0.2.0/24", VLAN: 10}, now)
	if len(w.hostDB.rows) != 1 {
		t.Fatalf("rows = %d, want one per device", len(w.hostDB.rows))
	}
	c := w.hostDB.rows[0].cells
	if c[9] != "VLAN 10 · eth0.10 · 192.0.2.0/24" {
		t.Errorf("segment = %q", c[9])
	}
	if c[0] != "192.0.2.5" || c[2] != "192.0.2.5, 192.0.2.9" || c[1] != "alice" || c[4] != "00:00:5e:00:53:01 (+1)" || c[8] != "arp, dhcp" {
		t.Errorf("cells = %q", c)
	}
	if n := len(w.reg.allHosts()); n != 1 {
		t.Errorf("allHosts = %d, want 1", n)
	}
}

func TestDisplayNameFallback(t *testing.T) {
	cases := []struct {
		r    scan.HostRecord
		typ  string
		want string
	}{
		{scan.HostRecord{Hostname: "alice"}, "", "alice"},
		{scan.HostRecord{Services: []scan.ServiceInfo{{Source: "mdns", Name: "0123456789abcdef0123456789abcdef"}, {Source: "mdns", Name: "Living Room"}}}, "", "Living Room"},
		{scan.HostRecord{Vendor: "Example Corp"}, "Speaker", "Example Corp Speaker"},
		{scan.HostRecord{}, "", "192.0.2.1"},
	}
	for _, c := range cases {
		if got := displayName(c.r, "192.0.2.1", c.typ); got != c.want {
			t.Errorf("displayName = %q, want %q", got, c.want)
		}
	}
}

func TestSplitAddrs(t *testing.T) {
	v4, v6 := splitAddrs([]string{"192.0.2.1", "fe80::1", "2001:db8::1"})
	if len(v4) != 1 || len(v6) != 2 || v6[0] != "2001:db8::1" {
		t.Errorf("v4=%v v6=%v", v4, v6)
	}
	if got := moreText(v6); got != "2001:db8::1 (+1)" {
		t.Errorf("moreText = %q", got)
	}
}

func TestServicesTabOneRowPerDevice(t *testing.T) {
	w := statusTestWindow()
	w.reg = newRegistry()
	w.hostDB = hostDBGrid(w)
	w.hostsTable = newGrid(nil, "").t
	w.svcs = newGrid(nil, "")
	now := time.Now()
	w.hostRecord(scan.HostRecord{IP: "192.0.2.5", ID: "dev1", Addrs: []string{"192.0.2.5", "2001:db8::5"}}, now)
	w.upsertService(scan.Service{ID: "a", Name: "AirPlay", IP: "192.0.2.5", Port: 7000, Proto: "tcp"}, now)
	w.upsertService(scan.Service{ID: "b", Name: "AirPlay", IP: "2001:db8::5", Port: 7000, Proto: "tcp"}, now)
	if len(w.svcs.rows) != 1 {
		t.Fatalf("rows = %d, want one per device and service", len(w.svcs.rows))
	}
	if c := w.svcs.rows[0].cells; c[1] != "192.0.2.5" || c[5] != "2001:db8::5" {
		t.Errorf("cells = %q", c)
	}
}

// A merge that arrives after the services were listed folds their rows into
// the device's, and the row takes the sensor's hostname.
func TestServicesRekeyedOnMerge(t *testing.T) {
	w := statusTestWindow()
	w.reg = newRegistry()
	w.hostDB = hostDBGrid(w)
	w.hostsTable = newGrid(nil, "").t
	w.svcs = newGrid(nil, "")
	now := time.Now()
	for _, s := range []scan.Service{
		{ID: "a", Name: "AirPlay", IP: "192.0.2.5", Port: 7000, Proto: "tcp"},
		{ID: "b", Name: "AirPlay", IP: "2001:db8::5", Port: 7000, Proto: "tcp"},
	} {
		w.reg.putService(s)
		w.upsertService(s, now)
	}
	if len(w.svcs.rows) != 2 {
		t.Fatalf("rows = %d before the merge, want 2", len(w.svcs.rows))
	}
	w.hostRecord(scan.HostRecord{IP: "192.0.2.5", ID: "dev1", Hostname: "den.example.org", Addrs: []string{"192.0.2.5", "2001:db8::5"}}, now)
	if len(w.svcs.rows) != 1 {
		t.Fatalf("rows = %d after the merge, want 1", len(w.svcs.rows))
	}
	if c := w.svcs.rows[0].cells; c[1] != "192.0.2.5" || c[2] != "den.example.org" || c[5] != "2001:db8::5" {
		t.Errorf("cells = %q", c)
	}
}

func TestDiscoveryOneRowPerDevice(t *testing.T) {
	w := statusTestWindow()
	w.reg = newRegistry()
	w.hostDB = hostDBGrid(w)
	w.hostsTable = newGrid(nil, "").t
	w.svcs = newGrid(nil, "")
	w.mdns = newGrid(nil, "")
	now := time.Now()
	w.hostRecord(scan.HostRecord{IP: "192.0.2.5", ID: "dev1", Addrs: []string{"192.0.2.5", "2001:db8::5"}}, now)
	for _, ip := range []string{"192.0.2.5", "2001:db8::5"} {
		w.onMsg(w.svc, scan.ServiceMsg{MDNSView: &scan.MDNSView{IP: ip, Key: ip + "k", Name: "Den", ServiceType: "AirPlay"}})
	}
	if len(w.mdns.rows) != 1 || w.mdns.rows[0].cells[0] != "192.0.2.5" {
		t.Errorf("mdns rows = %d, want one per device", len(w.mdns.rows))
	}
}
