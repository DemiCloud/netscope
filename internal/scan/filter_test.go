package scan

import (
	"net"
	"testing"
)

func fres(ip string, alive bool, mac, vendor string, ports ...int) Result {
	r := Result{IP: net.ParseIP(ip), Alive: alive, Vendor: vendor, OpenPorts: ports}
	if mac != "" {
		r.MAC, _ = net.ParseMAC(mac)
	}
	return r
}

func TestParseFilterSplit(t *testing.T) {
	f := ParseFilter(`alive open:22 -vendor:Acme web "my box" foo:bar open:x`)
	if len(f.preds) != 3 {
		t.Fatalf("preds = %d, want 3", len(f.preds))
	}
	if !f.preds[2].neg || f.preds[2].key != "vendor" {
		t.Errorf("pred 2 = %+v", f.preds[2])
	}
	if got, want := f.Text(), `web "my box" foo:bar open:x`; got != want {
		t.Errorf("Text = %q, want %q", got, want)
	}
	if !f.HasPredicates() || ParseFilter("web").HasPredicates() {
		t.Error("HasPredicates wrong")
	}
}

func TestFilterMatch(t *testing.T) {
	a := fres("192.0.2.10", true, "02:00:00:aa:bb:01", "Acme Corp", 22, 80)
	a.Hostname = "gw.example.org"
	a.OS = OSHint("Linux")
	a.PortServices = []PortService{{Port: 22, Name: "OpenSSH"}}
	b := fres("198.51.100.7", false, "", "")
	cases := []struct {
		q    string
		a, b bool
	}{
		{"", true, true},
		{"alive", true, false},
		{"-alive", false, true},
		{"alive:false", false, true},
		{"open:22", true, false},
		{"open:22 open:80", true, false},
		{"open:22 -open:80", false, false},
		{"open:443", false, false},
		{"vendor:acme", true, false},
		{`vendor:"acme corp"`, true, false},
		{"os:linux", true, false},
		{"host:example.org", true, false},
		{"mac:02-00-00-AA", true, false},
		{"ip:192.0.2.", true, false},
		{"ip:198.51.100.0/24", false, true},
		{"service:openssh", true, false},
		{"alive open:22 -vendor:cisco", true, false},
		{"plain text only", true, true},
		{"foo:bar", true, true},
	}
	for _, c := range cases {
		f := ParseFilter(c.q)
		if got := f.Match(a); got != c.a {
			t.Errorf("%q on a = %v, want %v", c.q, got, c.a)
		}
		if got := f.Match(b); got != c.b {
			t.Errorf("%q on b = %v, want %v", c.q, got, c.b)
		}
	}
}
