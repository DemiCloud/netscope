package guidg

import (
	"net"
	"strings"
	"testing"

	"github.com/demicloud/netscope/internal/netinfo"
)

const ndpMAC = "02:00:5e:00:00:01"

func ndpNA(target string) netinfo.NDPEvent {
	return netinfo.NDPEvent{Kind: "NA", SrcMAC: ndpMAC, SrcIP: target, DstIP: "ff02::1", Target: target, Link: ndpMAC}
}

func TestRegistryNDPCorrelatesByMAC(t *testing.T) {
	g := newRegistry()
	r := regRes("192.0.2.10")
	r.MAC, _ = net.ParseMAC(ndpMAC)
	g.setResult(r, regT0)

	for _, a := range []string{"fe80::1", "2001:db8::1", "fd00::1"} {
		if macs := g.addNDP(ndpNA(a), regT0); len(macs) != 1 || macs[0] != ndpMAC {
			t.Fatalf("macs = %v", macs)
		}
	}
	e := g.hosts["192.0.2.10"]
	if len(e.V6) != 3 || e.V6[0].IP != "fe80::1" {
		t.Fatalf("V6 = %+v", e.V6)
	}
	if s := e.summary(); !strings.Contains(s, "IPv6:") || !strings.Contains(s, "2001:db8::1 (global)") {
		t.Errorf("summary missing IPv6:\n%s", s)
	}
	var seen bool
	for _, o := range e.observations() {
		seen = seen || (o.Type == "IPv6" && o.Target == "fd00::1" && o.Source == "NDP")
	}
	if !seen {
		t.Error("no IPv6 observation")
	}
	if !strings.Contains(e.statusLine(regT0), "NDP") {
		t.Error("status line lacks NDP source")
	}
}

func TestRegistryNDPLateScanResult(t *testing.T) {
	g := newRegistry()
	g.addNDP(ndpNA("fe80::1"), regT0)
	r := regRes("192.0.2.11")
	r.MAC, _ = net.ParseMAC(ndpMAC)
	g.setResult(r, regT0)
	if len(g.hosts["192.0.2.11"].V6) != 1 {
		t.Errorf("V6 = %+v", g.hosts["192.0.2.11"].V6)
	}
	g.reset()
	if len(g.v6.Entries()) != 0 {
		t.Error("reset kept the address table")
	}
}

func TestNDPRows(t *testing.T) {
	g := newRegistry()
	g.addNDP(ndpNA("fe80::1"), regT0)
	g.addNDP(ndpNA("2001:db8::1"), regT0)
	rows := ndpRows(g.v6, ndpMAC)
	if len(rows) != 2 || rows[0].ID != "fe80::1" || rows[0].Cells[1] != "link-local" || rows[0].Cells[2] != ndpMAC {
		t.Errorf("rows = %+v", rows)
	}
	if ndpPlaceholder(true, true) == ndpPlaceholder(false, true) {
		t.Error("placeholders equal")
	}
}

func TestIsEUI64(t *testing.T) {
	for _, c := range []struct {
		ip, mac string
		want    bool
	}{
		{"fe80::200:5eff:fe00:53e8", "00:00:5e:00:53:e8", true}, // 0x00 with the U/L bit flipped is 0x02
		{"fe80::200:5eff:fe00:53e8", "02:00:5e:00:53:e8", false},
		{"fe80::200:5eff:fe00:532c", "00:00:5e:00:53:2c", true},
		{"fe80::1111:2222:3333:4444", "00:00:5e:00:53:86", false},
		{"not-an-ip", "00:00:5e:00:53:2c", false},
	} {
		if got := isEUI64(c.ip, c.mac); got != c.want {
			t.Errorf("isEUI64(%q, %q) = %v, want %v", c.ip, c.mac, got, c.want)
		}
	}
}
