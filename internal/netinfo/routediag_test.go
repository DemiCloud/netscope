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
