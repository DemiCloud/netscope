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
	if got := w.hostDB.rows[0].cells[6]; got != "scan, arp, dhcp" {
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
	if c[7] != "VLAN 10 · eth0.10 · 192.0.2.0/24" {
		t.Errorf("segment = %q", c[7])
	}
	if c[0] != "192.0.2.5" || c[11] != "192.0.2.9" || c[1] != "alice" || c[2] != "00:00:5e:00:53:01, 00:00:5e:00:53:02" || c[6] != "arp, dhcp" {
		t.Errorf("cells = %q", c)
	}
	if n := len(w.reg.allHosts()); n != 1 {
		t.Errorf("allHosts = %d, want 1", n)
	}
}
