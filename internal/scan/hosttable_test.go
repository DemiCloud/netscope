package scan

import (
	"net"
	"testing"
	"time"

	"github.com/demicloud/net-scope/internal/netinfo"
)

func TestHostTableMergesSources(t *testing.T) {
	var h hostTable
	now := time.Now()
	n := func(m ServiceMsg) []HostRecord { return h.observe(&m, now) }

	if got := n(ServiceMsg{Result: &Result{IP: net.ParseIP("192.0.2.2")}}); len(got) != 0 {
		t.Errorf("silent probe recorded: %v", got)
	}
	n(ServiceMsg{Result: &Result{IP: net.ParseIP("192.0.2.1"), Alive: true, Hostname: "alice"}})
	got := n(ServiceMsg{ARPEntry: &netinfo.ARPResult{IP: "192.0.2.1", MAC: "02:00:00:00:00:01"}})
	if len(got) != 1 || got[0].MAC != "02:00:00:00:00:01" || got[0].Hostname != "alice" ||
		len(got[0].Sources) != 2 || !got[0].Alive {
		t.Errorf("merged = %+v", got)
	}
	if got := n(ServiceMsg{ARPEntry: &netinfo.ARPResult{IP: "192.0.2.1", MAC: "02:00:00:00:00:01"}}); len(got) != 0 {
		t.Errorf("repeat reported a change: %v", got)
	}
	if got := n(ServiceMsg{BcastIP: "224.0.0.251", BcastSvc: &ServiceInfo{Source: "mdns"}}); len(got) != 0 {
		t.Errorf("multicast recorded: %v", got)
	}
	if got := n(ServiceMsg{BcastIP: "192.0.2.5", BcastSvc: &ServiceInfo{Source: "ssdp"}}); len(got) != 1 || got[0].Alive {
		t.Errorf("heard host = %+v", got)
	}
}
