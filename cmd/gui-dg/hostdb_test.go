package guidg

import (
	"testing"
	"time"

	"github.com/demicloud/net-scope/internal/scan"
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
	if got := w.hostDB.rows[0].cells[4]; got != "scan, arp, dhcp" {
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
