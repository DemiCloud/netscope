package guidg

import (
	"net"
	"testing"
	"time"

	"github.com/demicloud/netscope/internal/scan"
)

func TestTopologyGraph(t *testing.T) {
	gw := scan.Result{IP: net.ParseIP("192.0.2.1"), Alive: true, IsGateway: true,
		Device: scan.DeviceIdentity{Class: scan.IdentField{Value: scan.ClassRouter, Provenance: scan.Inferred}}}
	pr := scan.Result{IP: net.ParseIP("192.0.2.9"), Hostname: "printer1", Alive: true,
		Device: scan.DeviceIdentity{Class: scan.IdentField{Value: scan.ClassPrinter, Provenance: scan.Confirmed}}}
	nodes, edges, root := topologyGraph([]scan.Result{pr, gw}, nil, nil)
	if root != "192.0.2.1" || len(nodes) != 2 || len(edges) != 1 {
		t.Fatalf("root %q nodes %d edges %d", root, len(nodes), len(edges))
	}
	if edges[0].From != root || edges[0].To != "192.0.2.9" {
		t.Fatalf("edge %+v", edges[0])
	}
	for _, n := range nodes {
		switch n.ID {
		case "192.0.2.1":
			if !n.Dashed {
				t.Error("inferred gateway should be dashed")
			}
		case "192.0.2.9":
			if n.Dashed || n.Label != "printer1" {
				t.Errorf("printer node %+v", n)
			}
		}
	}
	nodes, _, root = topologyGraph([]scan.Result{pr}, nil, nil)
	if root != lanNode || len(nodes) != 2 {
		t.Fatalf("no gateway: root %q nodes %d", root, len(nodes))
	}
}

func TestTopologyOmitsHostsWithoutLife(t *testing.T) {
	up := scan.Result{IP: net.ParseIP("192.0.2.9"), Alive: true}
	down := scan.Result{IP: net.ParseIP("192.0.2.254")}
	nodes, edges, _ := topologyGraph([]scan.Result{down, up}, nil, nil)
	if len(nodes) != 2 || len(edges) != 1 { // LAN hub + the live host
		t.Fatalf("nodes %d edges %d", len(nodes), len(edges))
	}
	if hostSig([]scan.Result{up}) != hostSig([]scan.Result{down, up}) {
		t.Fatal("a dead address changed the map signature")
	}
}

func TestTopologyIncludesUnscannedHosts(t *testing.T) {
	g := newRegistry()
	now := time.Now()
	g.setRecord(scan.HostRecord{IP: "192.0.2.20", Hostname: "laptop", MAC: "00:00:5e:00:53:20",
		OS: "Windows", OSConfidence: 70, Sources: []string{"dhcp"}}, now)
	g.setRecord(scan.HostRecord{IP: "192.0.2.1", Sources: []string{"scan"}}, now)
	g.setResult(scan.Result{IP: net.ParseIP("192.0.2.1"), Alive: true, IsGateway: true}, now)
	hosts := g.allHosts()
	nodes, edges, root := topologyGraph(hosts, nil, nil)
	if root != "192.0.2.1" || len(nodes) != 2 || len(edges) != 1 {
		t.Fatalf("root %q nodes %d edges %d", root, len(nodes), len(edges))
	}
	for _, r := range hosts {
		if r.IP.String() == "192.0.2.20" && (r.OS != "Windows" || r.Hostname != "laptop" || r.MAC == nil) {
			t.Errorf("record not folded in: %+v", r)
		}
	}
}
