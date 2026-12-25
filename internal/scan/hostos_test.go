package scan

import (
	"net"
	"testing"
	"time"

	"github.com/demicloud/netscope/internal/netinfo"
)

func osOf(h *hostTable, ip string) (OSHint, uint8) {
	h.mu.Lock()
	defer h.mu.Unlock()
	r := h.hosts[ip]
	return r.OS, r.OSConfidence
}

func TestHostOSFromDHCPVendorClass(t *testing.T) {
	var h hostTable
	h.observe(ptr(ServiceMsg{DHCP: &netinfo.DHCPEvent{ClientIP: "192.0.2.50",
		ClientMAC: "00:00:5e:00:53:01", VendorClass: "MSFT 5.0"}}), time.Now())
	if os, conf := osOf(&h, "192.0.2.50"); os != OSWindows || conf < minScore {
		t.Errorf("os = %q conf %d", os, conf)
	}
}

func TestHostOSFromVendorWithoutScan(t *testing.T) {
	var h hostTable
	h.observe(ptr(ServiceMsg{Result: &Result{IP: net.ParseIP("192.0.2.9"), Alive: true, Vendor: "MikroTik"}}), time.Now())
	if os, _ := osOf(&h, "192.0.2.9"); os != OSRouterOS {
		t.Errorf("os = %q", os)
	}
}

func TestHostOSScanReplacesPassive(t *testing.T) {
	var h hostTable
	now := time.Now()
	h.observe(ptr(ServiceMsg{DHCP: &netinfo.DHCPEvent{ClientIP: "192.0.2.50", VendorClass: "MSFT 5.0"}}), now)
	h.observe(ptr(ServiceMsg{Result: &Result{IP: net.ParseIP("192.0.2.50"), Alive: true,
		OS: OSLinux, OSConfidence: 40}}), now)
	if os, conf := osOf(&h, "192.0.2.50"); os != OSLinux || conf != 40 {
		t.Errorf("os = %q conf %d", os, conf)
	}
	// A later weaker passive hint does not undo it.
	h.observe(ptr(ServiceMsg{DHCP: &netinfo.DHCPEvent{ClientIP: "192.0.2.50", VendorClass: "udhcp 1.0"}}), now)
	if os, _ := osOf(&h, "192.0.2.50"); os != OSLinux {
		t.Errorf("os = %q", os)
	}
}

func TestHostOSFromBroadcastService(t *testing.T) {
	var h hostTable
	h.observe(ptr(ServiceMsg{BcastIP: "192.0.2.60",
		BcastSvc: &ServiceInfo{Source: "mdns", Name: "files", Type: "_afpovertcp._tcp"}}), time.Now())
	if os, conf := osOf(&h, "192.0.2.60"); os != OSMacOS || conf < minScore {
		t.Errorf("os = %q conf %d", os, conf)
	}
}

func TestHostRecordEnrichedByScanAndProbe(t *testing.T) {
	var h hostTable
	now := time.Now()
	h.observe(ptr(ServiceMsg{Result: &Result{IP: net.ParseIP("192.0.2.70"), Alive: true, IsGateway: true,
		OpenPorts: []int{80}, Device: DeviceIdentity{Class: IdentField{Value: ClassRouter, Provenance: Inferred}}}}), now)
	h.observe(ptr(ServiceMsg{ProbeResult: &ProbeResult{IP: "192.0.2.70", Port: 22, Type: "SSH", Result: "SSH-2.0-test"}}), now)
	h.mu.Lock()
	defer h.mu.Unlock()
	r := h.hosts["192.0.2.70"]
	if r.Class != ClassRouter || !r.ClassInferred || !r.Gateway || len(r.Ports) != 2 || r.Banners[22] != "SSH-2.0-test" {
		t.Errorf("record = %+v", r)
	}
}

func TestHostRecordCarriesAnnouncedServices(t *testing.T) {
	var h hostTable
	now := time.Now()
	m := ServiceMsg{BcastIP: "192.0.2.7", BcastSvc: &ServiceInfo{Source: "mdns", Name: "Office", Type: "_ipp._tcp", Port: 631}}
	recs := h.observe(&m, now)
	if len(recs) != 1 || len(recs[0].Services) != 1 || recs[0].Class != ClassPrinter || recs[0].ClassInferred {
		t.Fatalf("record = %+v", recs)
	}
	if again := h.observe(&m, now.Add(time.Second)); len(again) != 0 {
		t.Errorf("a repeated announcement changed the record: %+v", again)
	}
}

func TestHostOpenPortsPersist(t *testing.T) {
	var h hostTable
	now := time.Now()
	m := ServiceMsg{ProbeResult: &ProbeResult{IP: "192.0.2.8", Port: 22, Result: "SSH-2.0-test"}}
	h.observe(&m, now)
	var h2 hostTable
	h2.load(h.export(), now)
	if got := h2.hosts["192.0.2.8"].Ports; len(got) != 1 || got[0] != 22 {
		t.Errorf("ports after reload = %v", got)
	}
}
