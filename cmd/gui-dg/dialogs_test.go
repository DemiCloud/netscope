package guidg

import (
	"reflect"
	"strings"
	"testing"

	"github.com/demicloud/netscope/internal/netinfo"
)

func TestRouteDestCIDR(t *testing.T) {
	e := netinfo.RouteEntry{Dest: "192.0.2.0", Mask: "255.255.255.0"}
	if got := routeDestCIDR(e); got != "192.0.2.0/24" {
		t.Errorf("got %q", got)
	}
	if got := routeDestCIDR(netinfo.RouteEntry{Dest: "::1", Mask: ""}); got != "::1" {
		t.Errorf("got %q", got)
	}
}

func TestConnCells(t *testing.T) {
	e := netinfo.SocketEntry{Proto: "TCP", LocalAddr: "192.0.2.1", LocalPort: 80, RemoteAddr: "2001:db8::1", RemotePort: 443, State: "ESTABLISHED"}
	want := []string{"TCP", "192.0.2.1:80", emDash, "[2001:db8::1]:443", "ESTABLISHED", "", ""}
	if got := connCells(e); !reflect.DeepEqual(got, want) {
		t.Errorf("got %v", got)
	}
	if got := connAddrStr("", 0); got != emDash {
		t.Errorf("got %q", got)
	}
	e.PID = 42
	if connCells(e)[5] != "42" {
		t.Error("pid")
	}
}

func TestArpCells(t *testing.T) {
	got := arpCells(netinfo.ARPResult{IP: "192.0.2.5", MAC: "not-a-mac", Type: "dynamic"})
	want := []string{"192.0.2.5", "not-a-mac", emDash, "dynamic", emDash}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v", got)
	}
	if arpCells(netinfo.ARPResult{IfIndex: 7})[4] != "7" {
		t.Error("ifindex")
	}
}

func TestEventCells(t *testing.T) {
	e := netinfo.EventLogEntry{Time: "2026-01-02T03:04:05Z", Source: "s", EventID: 4199, Level: "Warning", Summary: "x"}
	want := []string{"2026-01-02 03:04:05", "s", "4199", "Warning", "x"}
	if got := eventCells(e); !reflect.DeepEqual(got, want) {
		t.Errorf("got %v", got)
	}
	if eventTime("short") != "short" {
		t.Error("short time")
	}
}

func TestHostsCells(t *testing.T) {
	got := hostsCells(netinfo.HostsEntry{IP: "192.0.2.9", Hostnames: []string{"a.example.com", "b"}, Comment: "c"})
	if !reflect.DeepEqual(got, []string{"192.0.2.9", "a.example.com b", "c"}) {
		t.Errorf("got %v", got)
	}
}

func TestCommands(t *testing.T) {
	if c := cmdARPDelete("192.0.2.1"); c.Cmd != "arp-delete" || c.Target != "192.0.2.1" {
		t.Errorf("%+v", c)
	}
	if c := cmdDNSDelete("a.example.com"); c.Cmd != "dns-delete" || c.Target != "a.example.com" {
		t.Errorf("%+v", c)
	}
	if cmdARPClear().Cmd != "arp-clear" || cmdDNSClear().Cmd != "dns-clear" {
		t.Error("clear")
	}
	r := netinfo.RouteEntry{Dest: "192.0.2.0", Mask: "255.255.255.0", Gateway: "192.0.2.1"}
	if c := cmdRouteDelete(r); c.Cmd != "route-delete" || c.Target != "192.0.2.0|255.255.255.0|192.0.2.1" {
		t.Errorf("%+v", c)
	}
	h := netinfo.HostsEntry{IP: "192.0.2.9", Hostnames: []string{"a", "b"}}
	if c := cmdHostsDelete(h); c.Cmd != "hosts-delete" || c.Target != "192.0.2.9\ta b" {
		t.Errorf("%+v", c)
	}
	c := cmdHostsAdd("192.0.2.9", []string{"a"})
	if c.Cmd != "hosts-add" || c.HostsAdd == nil || c.HostsAdd.IP != "192.0.2.9" || len(c.HostsAdd.Hostnames) != 1 {
		t.Errorf("%+v", c)
	}
}

func TestParseHostsAdd(t *testing.T) {
	ip, names, err := parseHostsAdd(" 192.0.2.9 ", "a.example.com   b")
	if err != nil || ip != "192.0.2.9" || len(names) != 2 {
		t.Errorf("%q %v %v", ip, names, err)
	}
	if _, _, err := parseHostsAdd("nope", "a"); err == nil {
		t.Error("bad ip accepted")
	}
	if _, _, err := parseHostsAdd("192.0.2.9", "  "); err == nil {
		t.Error("no names accepted")
	}
}

func TestStatusLine(t *testing.T) {
	cases := []struct {
		loading    bool
		status     string
		shown, tot int
		want       string
	}{
		{true, "", 0, 3, "Loading... 3"},
		{false, "offline", 0, 0, "offline"},
		{false, "", 2, 5, "2 of 5 entries"},
		{false, "", 1, 1, "1 entry"},
		{false, "", 4, 4, "4 entries"},
	}
	for _, c := range cases {
		if got := statusLine(c.loading, c.status, c.shown, c.tot); got != c.want {
			t.Errorf("got %q want %q", got, c.want)
		}
	}
}

func TestParseSizeAndExt(t *testing.T) {
	if s, ok := parseSize("640x480"); !ok || s.W != 640 || s.H != 480 {
		t.Errorf("%v %v", s, ok)
	}
	for _, bad := range []string{"", "x", "10x10", "axb", "640"} {
		if _, ok := parseSize(bad); ok {
			t.Errorf("accepted %q", bad)
		}
	}
	if pathExt(`C:\a.b\file`) != "" || pathExt("/x/y.JSON") != ".JSON" {
		t.Error("pathExt")
	}
}

func TestCSVToJSON(t *testing.T) {
	b, err := csvToJSON("A,B\n1,\"x,y\"\n")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if !strings.Contains(s, `"A": "1"`) || !strings.Contains(s, `"B": "x,y"`) {
		t.Errorf("got %s", s)
	}
	if b, _ := csvToJSON(""); strings.TrimSpace(string(b)) != "[]" {
		t.Errorf("empty: %s", b)
	}
}

func TestRowsTSVCSV(t *testing.T) {
	rows := [][]string{{"a", "b\tc"}, {"d,e", "f"}}
	if got := rowsTSV(nil, rows); got != "a\tb c\nd,e\tf" && got != "a\tb c\nd,e\tf\n" {
		t.Errorf("tsv %q", got)
	}
	if got := rowsCSV([]string{"H1", "H2"}, rows); !strings.HasPrefix(got, "H1,H2\n") || !strings.Contains(got, `"d,e",f`) {
		t.Errorf("csv %q", got)
	}
}

func TestParseRouteAdd(t *testing.T) {
	cases := []struct{ dest, gw, metric, want string }{
		{"198.51.100.0/24", "192.0.2.1", "", "198.51.100.0|255.255.255.0|192.0.2.1"},
		{"default", "192.0.2.1", "100", "0.0.0.0|0.0.0.0|192.0.2.1|100"},
		{"198.51.100.0/24", "192.0.2.1", "x", ""},
		{"198.51.100.5/24", "192.0.2.1", "", ""},
		{"198.51.100.0", "192.0.2.1", "", ""},
		{"198.51.100.0/24", "nope", "", ""},
		{"2001:db8::/32", "192.0.2.1", "", ""},
	}
	for _, c := range cases {
		got, err := parseRouteAdd(c.dest, c.gw, c.metric)
		if (err != nil) != (c.want == "") || got != c.want {
			t.Errorf("parseRouteAdd(%q,%q,%q) = %q, %v; want %q", c.dest, c.gw, c.metric, got, err, c.want)
		}
	}
	if c := cmdRouteAdd("a|b|c"); c.Cmd != "route-add" || c.Target != "a|b|c" {
		t.Errorf("cmdRouteAdd = %+v", c)
	}
}
