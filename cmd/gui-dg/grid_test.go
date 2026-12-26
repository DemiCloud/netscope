package guidg

import (
	"strings"
	"testing"
	"time"

	"github.com/demicloud/netscope/internal/scan"
)

func TestAnnounceGroupsDeviceTypes(t *testing.T) {
	g := &grid{byID: map[string]int{}}
	now := time.Now()
	srv := "EXOS/OpenWrt UPnP/1.1 MiniUPnPd/2.2.0"
	for _, typ := range []string{
		"urn:schemas-upnp-org:service:WANIPConnection:1",
		"urn:schemas-upnp-org:device:WANDevice:1",
		"urn:schemas-upnp-org:device:InternetGatewayDevice:1",
		"upnp:rootdevice",
		"urn:schemas-upnp-org:device:InternetGatewayDevice:1", // repeat
	} {
		g.announce("192.0.2.1", scan.ServiceInfo{Source: "ssdp", Name: srv, Type: typ}, now)
	}
	if len(g.rows) != 1 {
		t.Fatalf("rows = %d, want 1", len(g.rows))
	}
	c := g.rows[0].cells
	if c[4] != "urn:schemas-upnp-org:device:InternetGatewayDevice:1 (+3)" || c[5] != "5" {
		t.Errorf("cells = %v", c)
	}
	if got := g.rawText([]int{0}); strings.Count(got, "\n") != 3 {
		t.Errorf("raw = %q, want 4 distinct types", got)
	}

	// WSD: a type-less hello merges into the typed row for the same host.
	g.announce("192.0.2.9", scan.ServiceInfo{Source: "wsd"}, now)
	g.announce("192.0.2.9", scan.ServiceInfo{Source: "wsd", Type: "wsdp:Device"}, now)
	if len(g.rows) != 2 || g.rows[1].cells[4] != "wsdp:Device" {
		t.Errorf("wsd rows = %v", g.rows)
	}
}

func TestAnnounceDedupes(t *testing.T) {
	g := &grid{byID: map[string]int{}}
	now := time.Now()
	s := scan.ServiceInfo{Source: "mdns", Name: `Living\ Room\ TV`, Type: "_airplay._tcp"}
	for i := 0; i < 3; i++ {
		g.announce("192.0.2.10", s, now)
	}
	g.announce("192.0.2.11", s, now)
	if len(g.rows) != 2 {
		t.Fatalf("rows = %d, want 2", len(g.rows))
	}
	c := g.rows[0].cells
	if c[3] != "Living Room TV" || c[5] != "3" {
		t.Errorf("cells = %v", c)
	}
}
