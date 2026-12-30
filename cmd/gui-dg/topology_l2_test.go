package guidg

import (
	"net"
	"testing"
	"time"

	"github.com/demicloud/netscope/internal/netinfo"
	"github.com/demicloud/netscope/internal/scan"
)

func TestTopologyNeighbors(t *testing.T) {
	host := func(ip string, gw bool) scan.Result {
		return scan.Result{IP: net.ParseIP(ip), Alive: true, IsGateway: gw}
	}
	hosts := []scan.Result{host("192.0.2.1", true), host("192.0.2.10", false), host("192.0.2.20", false), host("198.51.100.5", false)}
	ifs := []netinfo.InterfaceEntry{{State: "up", Type: "ethernet", MAC: "00:00:5e:00:53:10", Addrs4: []string{"192.0.2.10/24"}}}
	sw := netinfo.L2DiscEvent{Device: "sw1.example.com", SrcMAC: "00:00:5e:00:53:02", PortID: "Gi1/0/5", Capabilities: []string{"Bridge"}}

	type edge struct {
		from, to string
		dashed   bool
	}
	graph := func(evs ...netinfo.L2DiscEvent) map[edge]bool {
		_, edges, _ := topologyGraph(hosts, evs, ifs)
		out := map[edge]bool{}
		for _, e := range edges {
			out[edge{e.From, e.To, e.Dashed}] = true
		}
		if len(out) != len(edges) {
			t.Fatalf("duplicate edges: %v", edges)
		}
		return out
	}
	check := func(got map[edge]bool, want ...edge) {
		t.Helper()
		if len(got) != len(want) {
			t.Fatalf("edges = %v, want %v", got, want)
		}
		for _, e := range want {
			if !got[e] {
				t.Fatalf("edges = %v, missing %v", got, e)
			}
		}
	}

	const gw, me, peer, far, hub = "192.0.2.1", "192.0.2.10", "192.0.2.20", "198.51.100.5", "l2:sw1.example.com"

	// One switch: the subnet hangs off it; only the sensor's link is solid.
	check(graph(sw), edge{me, hub, false}, edge{gw, hub, true}, edge{hub, peer, true}, edge{gw, far, false})

	// The sensor's own advertisement is not a neighbor.
	self := sw
	self.SrcMAC = ifs[0].MAC
	check(graph(self), edge{gw, me, false}, edge{gw, peer, false}, edge{gw, far, false})

	// A phone with a built-in switch does not collect the other hosts.
	phone := sw
	phone.Capabilities = []string{"Bridge", "Telephone"}
	check(graph(phone), edge{me, hub, false}, edge{gw, me, false}, edge{gw, peer, false}, edge{gw, far, false})
}

func TestLiveNeighbors(t *testing.T) {
	now := time.Unix(1000, 0)
	all := []l2Seen{
		{netinfo.L2DiscEvent{Device: "old", TTL: 120}, now.Add(-121 * time.Second)},
		{netinfo.L2DiscEvent{Device: "new", TTL: 120}, now.Add(-60 * time.Second)},
	}
	if got := liveNeighbors(all, now); len(got) != 1 || got[0].Device != "new" {
		t.Fatalf("liveNeighbors = %v", got)
	}
}

// A switch that floods CDP lets devices behind it be heard too.
func TestTopologyFloodedNeighbors(t *testing.T) {
	ifs := []netinfo.InterfaceEntry{{State: "up", Type: "ethernet", Addrs4: []string{"192.0.2.10/24"}, Gateway4: "192.0.2.1"}}
	ad := func(proto, name string, addrs ...string) netinfo.L2DiscEvent {
		return netinfo.L2DiscEvent{Protocol: proto, Device: name, Capabilities: []string{"Bridge"}, Addresses: addrs}
	}
	nodes, edges, root := topologyGraph(nil, []netinfo.L2DiscEvent{
		ad("CDP", "near"), ad("LLDP", "near"), ad("CDP", "far"), ad("CDP", "router", "192.0.2.1"),
	}, ifs)
	if root != "l2:near" {
		t.Errorf("root = %q, want the directly connected switch", root)
	}
	labels := map[string]string{}
	for _, n := range nodes {
		labels[n.ID] = n.Label
	}
	if labels["l2:far"] != "far (heard)" || labels["192.0.2.1"] != "router (heard)" || labels[lanNode] != "" {
		t.Errorf("labels = %v", labels)
	}
	for _, e := range edges {
		if e.From == "l2:far" || e.To == "l2:far" {
			t.Errorf("heard-only device has a link: %+v", e)
		}
	}
	if len(edges) != 2 { // gateway to switch, sensor to switch
		t.Errorf("edges = %+v", edges)
	}
}
