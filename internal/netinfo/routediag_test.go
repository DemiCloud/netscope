package netinfo

import (
	"strings"
	"testing"
)

func def(gw, ifc string, metric uint32) RouteEntry {
	return RouteEntry{Dest: "0.0.0.0", Mask: "0.0.0.0", Gateway: gw, Interface: ifc, Metric: metric}
}

func TestRouteFindingsDuplicateDefault(t *testing.T) {
	routes := []RouteEntry{
		def("192.0.2.1", "eth0", 100),
		def("198.51.100.1", "wlan0", 100),
		{Dest: "192.0.2.0", Mask: "255.255.255.0", Interface: "eth0", Metric: 100},
	}
	f := RouteFindings(routes)
	if len(f) != 1 || f[0].Kind != "duplicate-default" {
		t.Fatalf("findings = %+v", f)
	}
	if !strings.Contains(f[0].Detail, "eth0 via 192.0.2.1") || !strings.Contains(f[0].Detail, "wlan0 via 198.51.100.1") {
		t.Fatalf("detail = %q", f[0].Detail)
	}
}

func TestRouteFindingsNoneWhenMetricsDiffer(t *testing.T) {
	if f := RouteFindings([]RouteEntry{def("192.0.2.1", "eth0", 100), def("198.51.100.1", "wlan0", 600)}); f != nil {
		t.Fatalf("a backup route is not a duplicate: %+v", f)
	}
}

func TestRouteFindingsNoneForSameInterface(t *testing.T) {
	if f := RouteFindings([]RouteEntry{def("192.0.2.1", "eth0", 100), def("192.0.2.2", "eth0", 100)}); f != nil {
		t.Fatalf("same interface is not a conflict: %+v", f)
	}
}

func TestRouteFindingsOverlap(t *testing.T) {
	routes := []RouteEntry{
		{Dest: "192.0.2.0", Mask: "255.255.255.0", Gateway: "0.0.0.0", Interface: "eth0", Metric: 100},
		{Dest: "192.0.2.0", Mask: "255.255.255.0", Gateway: "0.0.0.0", Interface: "wlan0", Metric: 100},
		{Dest: "198.51.100.0", Mask: "255.255.255.0", Gateway: "0.0.0.0", Interface: "eth0", Metric: 100},
		{Dest: "198.51.100.0", Mask: "255.255.255.0", Gateway: "0.0.0.0", Interface: "wlan0", Metric: 600},
	}
	f := RouteFindings(routes)
	if len(f) != 1 || f[0].Kind != "asymmetric-risk" {
		t.Fatalf("got %+v", f)
	}
}

func TestRouteFindingsSameGatewayMAC(t *testing.T) {
	routes := []RouteEntry{
		{Dest: "0.0.0.0", Mask: "0.0.0.0", Gateway: "192.0.2.1", Interface: "eth0", Metric: 100},
		{Dest: "0.0.0.0", Mask: "0.0.0.0", Gateway: "198.51.100.1", Interface: "wlan0", Metric: 600},
		{Dest: "0.0.0.0", Mask: "0.0.0.0", Gateway: "203.0.113.1", Interface: "eth1", Metric: 700},
	}
	GatewayMACs(routes, []ARPResult{
		{IP: "192.0.2.1", MAC: "00:00:5E:00:53:01"},
		{IP: "198.51.100.1", MAC: "00:00:5e:00:53:01"},
		{IP: "203.0.113.1", MAC: "00:00:5e:00:53:02"},
	})
	var got []RouteFinding
	for _, f := range RouteFindings(routes) {
		if f.Kind == "asymmetric-risk" {
			got = append(got, f)
		}
	}
	if len(got) != 1 || !strings.Contains(got[0].Detail, "eth0 via 192.0.2.1 and wlan0 via 198.51.100.1") {
		t.Fatalf("findings = %+v", got)
	}
}

func TestGatewayBindings(t *testing.T) {
	a, b := def("192.0.2.1", "eth0", 100), def("198.51.100.1", "wlan0", 600)
	a.GatewayMAC = "02:00:00:00:00:01"
	g := GatewayBindings([]RouteEntry{b, a, a, {Dest: "192.0.2.0", Mask: "255.255.255.0", Interface: "eth0"}})
	if len(g) != 2 || g[0].Interface != "eth0" || !g[0].Active || g[0].MAC != a.GatewayMAC || g[1].Active {
		t.Fatalf("bindings = %+v", g)
	}
	if GatewayBindings(nil) != nil {
		t.Fatal("no routes, no bindings")
	}
}
