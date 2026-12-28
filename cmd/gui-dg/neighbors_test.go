package guidg

import (
	"reflect"
	"testing"
	"time"

	"github.com/demicloud/netscope/internal/netinfo"
)

func TestNeighborCells(t *testing.T) {
	tests := []struct {
		name string
		ev   netinfo.L2DiscEvent
		want []string
	}{
		{"lldp", netinfo.L2DiscEvent{Protocol: "LLDP", SrcMAC: "02:00:5e:10:00:01", Device: "sw1", PortID: "Gi1",
			Description: "Example OS", Addresses: []string{"192.0.2.7"}},
			[]string{"LLDP", "sw1", "Gi1", "Example OS", "192.0.2.7"}},
		{"cdp marked proprietary, platform wins", netinfo.L2DiscEvent{Protocol: "CDP", SrcMAC: "02:00:5e:10:00:02", Device: "sw2",
			PortID: "Gi2", Platform: "C9999", Description: "IOS", Addresses: []string{"192.0.2.9", "2001:db8::1"}},
			[]string{"CDP (Cisco)", "sw2", "Gi2", "C9999", "192.0.2.9, 2001:db8::1"}},
		{"falls back to caps and MAC", netinfo.L2DiscEvent{Protocol: "LLDP", SrcMAC: "02:00:5e:10:00:03", Device: "x",
			PortID: "1", Capabilities: []string{"Bridge", "Router"}},
			[]string{"LLDP", "x", "1", "Bridge, Router", "02:00:5e:10:00:03"}},
	}
	for _, tc := range tests {
		if got := neighborCells(&tc.ev); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
	a := netinfo.L2DiscEvent{Protocol: "LLDP", SrcMAC: "m", PortID: "1"}
	b := a
	b.Protocol = "CDP"
	if neighborID(&a) == neighborID(&b) {
		t.Error("protocol must be part of the row identity")
	}
	if neighborsPlaceholder(true, true) == neighborsPlaceholder(false, true) {
		t.Error("placeholder ignores capability")
	}
}

func TestRegistryAddL2Disc(t *testing.T) {
	g := newRegistry()
	now := time.Now()
	ev := netinfo.L2DiscEvent{Protocol: "CDP", PortID: "Gi1", Device: "sw", Platform: "old", Addresses: []string{"192.0.2.9", "bad", "2001:db8::1"}}
	g.addL2Disc(ev, now)
	ev.Platform = "new"
	g.addL2Disc(ev, now) // same port: replaced, not appended
	e := g.hosts["192.0.2.9"]
	if e == nil || len(e.Neighbors) != 1 || e.Neighbors[0].Platform != "new" {
		t.Fatalf("entry = %+v", e)
	}
	if g.hosts["2001:db8::1"] == nil || g.hosts["bad"] != nil {
		t.Errorf("hosts = %v", g.hosts)
	}
	g.addL2Disc(netinfo.L2DiscEvent{Protocol: "LLDP", PortID: "Gi1", Addresses: []string{"192.0.2.9"}}, now)
	if len(e.Neighbors) != 2 {
		t.Errorf("neighbors = %d, want 2", len(e.Neighbors))
	}
}
