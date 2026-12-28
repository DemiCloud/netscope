package scan

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/demicloud/netscope/internal/netinfo"
)

const leaseMAC = "00:00:5e:00:53:01"

// leaseEngine returns an engine whose ARP probe answers from owners, with one
// host already known at 192.0.2.10.
func leaseEngine(t *testing.T, owners map[string]string) *Engine {
	t.Helper()
	old := leaseChecks
	leaseChecks = []time.Duration{0}
	t.Cleanup(func() { leaseChecks = old })
	e := &Engine{}
	e.hosts.segment = func(ip string) (netinfo.Segment, bool) {
		return netinfo.Segment{Iface: "eth0", Subnet: "192.0.2.0/24"}, strings.HasPrefix(ip, "192.0.2.")
	}
	e.leases.probe = func(_ string, ip net.IP) net.HardwareAddr {
		mac, err := net.ParseMAC(owners[ip.String()])
		if err != nil {
			return nil
		}
		return mac
	}
	e.hosts.observe(&ServiceMsg{ProbeResult: &ProbeResult{IP: "192.0.2.10", Port: 22, Result: "open"}}, time.Unix(1000, 0))
	e.hosts.observe(&ServiceMsg{ARPEntry: &netinfo.ARPResult{IP: "192.0.2.10", MAC: leaseMAC}}, time.Unix(1000, 0))
	return e
}

func runLease(e *Engine, d netinfo.DHCPEvent) (evs []HostEvent, gone []string) {
	e.confirmLease(context.Background(), d,
		func(m *ServiceMsg) { e.hosts.observe(m, time.Unix(2000, 0)) },
		func(ev HostEvent) { evs = append(evs, ev) },
		func(ips []string, _ []HostRecord) { gone = append(gone, ips...) })
	return evs, gone
}

func leaseRequest(ip string) netinfo.DHCPEvent {
	return netinfo.DHCPEvent{Type: netinfo.DHCPRequest, ClientMAC: leaseMAC, ClientIP: "0.0.0.0",
		RequestedIP: ip, Hostname: "phone"}
}

func TestConfirmLeaseMovesHost(t *testing.T) {
	e := leaseEngine(t, map[string]string{"192.0.2.20": leaseMAC})
	id := e.hosts.hosts["192.0.2.10"].ID
	evs, gone := runLease(e, leaseRequest("192.0.2.20"))

	if e.hosts.hosts["192.0.2.10"] != nil {
		t.Error("old address kept")
	}
	r := e.hosts.hosts["192.0.2.20"]
	if r == nil {
		t.Fatal("new address not recorded")
	}
	if r.Hostname != "phone" || r.ID != id && r.ID == "" || !r.FirstSeen.Equal(time.Unix(1000, 0)) || len(r.Ports) != 1 {
		t.Errorf("history not carried over: %+v", r)
	}
	if len(gone) != 1 || gone[0] != "192.0.2.10" {
		t.Errorf("retired %v", gone)
	}
	if len(evs) != 1 || evs[0].Kind != EventIPChanged || evs[0].Old != "192.0.2.10" || evs[0].New != "192.0.2.20" {
		t.Errorf("events %+v", evs)
	}
}

func TestConfirmLeaseAddsNewDevice(t *testing.T) {
	const mac, ip = "00:00:5e:00:53:03", "192.0.2.30"
	req := leaseRequest(ip)
	req.ClientMAC = mac

	e := leaseEngine(t, map[string]string{ip: mac})
	_, gone := runLease(e, req)
	r := e.hosts.hosts[ip]
	if r == nil || r.MAC != mac || r.Hostname != "phone" {
		t.Fatalf("new device not recorded: %+v", r)
	}
	if e.hosts.hosts["192.0.2.10"] == nil || len(gone) != 0 {
		t.Errorf("another device was retired: %v", gone)
	}

	e = leaseEngine(t, nil)
	runLease(e, req)
	if e.hosts.hosts[ip] != nil {
		t.Error("a device that never answered was recorded")
	}
}

func TestConfirmLeaseKeepsAnsweringAddress(t *testing.T) {
	e := leaseEngine(t, map[string]string{"192.0.2.10": leaseMAC, "192.0.2.20": leaseMAC})
	evs, gone := runLease(e, leaseRequest("192.0.2.20"))
	if e.hosts.hosts["192.0.2.10"] == nil || e.hosts.hosts["192.0.2.20"] == nil || len(gone) != 0 || len(evs) != 0 {
		t.Errorf("an address that still answers was retired: gone %v events %+v", gone, evs)
	}
}

func TestConfirmLeaseUnconfirmed(t *testing.T) {
	for name, tc := range map[string]struct {
		owners map[string]string
		ip     string
	}{
		"nobody answers": {nil, "192.0.2.20"},
		"another host":   {map[string]string{"192.0.2.20": "00:00:5e:00:53:02"}, "192.0.2.20"},
		"off-link":       {map[string]string{"198.51.100.20": leaseMAC}, "198.51.100.20"},
	} {
		e := leaseEngine(t, tc.owners)
		_, gone := runLease(e, leaseRequest(tc.ip))
		if e.hosts.hosts[tc.ip] != nil || e.hosts.hosts["192.0.2.10"] == nil || len(gone) != 0 {
			t.Errorf("%s: the host database changed", name)
		}
	}
}

func TestDHCPOfferIsNotAHost(t *testing.T) {
	var h hostTable
	h.observe(&ServiceMsg{DHCP: &netinfo.DHCPEvent{Type: netinfo.DHCPOffer, ClientMAC: leaseMAC,
		OfferedIP: "192.0.2.20"}}, time.Unix(1000, 0))
	if len(h.hosts) != 0 {
		t.Error("an offered address was recorded as a host")
	}
}
