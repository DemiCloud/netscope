package guidg

import (
	"testing"
	"time"

	"github.com/demicloud/netscope/internal/scan"
)

func TestHostRowForResolvesNamesAddressesAndMACs(t *testing.T) {
	w := statusTestWindow()
	w.reg = newRegistry()
	w.hostDB = hostDBGrid(w)
	w.hostsTable = newGrid(nil, "").t
	w.svcs = newGrid(nil, "")
	now := time.Now()
	w.hostRecord(scan.HostRecord{IP: "192.0.2.2", Hostname: "sw-001"}, now)
	w.hostRecord(scan.HostRecord{IP: "192.0.2.5", Hostname: "alice", MAC: "02:00:00:00:00:05",
		Addrs: []string{"192.0.2.5", "2001:db8::5"}}, now)

	alice := w.hostRowFor("alice")
	if alice < 0 || w.hostDB.rows[alice].id != "192.0.2.5" {
		t.Fatalf("by hostname: row %d", alice)
	}
	for _, ref := range []string{"192.0.2.5", "2001:DB8:0::5", "2001:db8::5%eth0", "02:00:00:00:00:05", "ALICE"} {
		if got := w.hostRowFor(ref); got != alice {
			t.Errorf("hostRowFor(%q) = %d, want %d", ref, got, alice)
		}
	}
	if got := w.hostRowFor("sw-001"); got < 0 || got == alice {
		t.Errorf("sw-001 resolved to %d", got)
	}
	for _, ref := range []string{"", "nobody", "192.0.2.99"} {
		if got := w.hostRowFor(ref); got != -1 {
			t.Errorf("hostRowFor(%q) = %d, want -1", ref, got)
		}
	}
}
