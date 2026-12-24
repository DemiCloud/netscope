package guidg

import (
	"encoding/json"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/DemiCloud/DemiGlass/ui"
	"github.com/demicloud/net-scope/internal/scan"
)

func res(ip string, alive, partial bool) scan.Result {
	return scan.Result{IP: net.ParseIP(ip), Alive: alive, Partial: partial}
}

func TestInterfaceColumn(t *testing.T) {
	if !hostCols[hcInterface].Hidden {
		t.Error("Interface column must be hidden by default")
	}
	r := res("192.0.2.1", true, false)
	if got := hostCell(r, hcInterface); got != "—" {
		t.Errorf("unknown interface = %q, want dash", got)
	}
	r.Interface = "eth0"
	if got := hostCell(r, hcInterface); got != "eth0" {
		t.Errorf("interface cell = %q, want eth0", got)
	}
	if h := toHostJSON(r); h.Interface != "eth0" {
		t.Errorf("json interface = %q, want eth0", h.Interface)
	}
}

func TestHostStyle(t *testing.T) {
	alive, dead, pend := res("192.0.2.1", true, false), res("192.0.2.2", false, false), res("192.0.2.3", false, true)
	if hostStyle(alive, hcStatus).Dot != colGreen || hostStyle(alive, hcIP).Fg.A != 0 {
		t.Error("alive: green dot, normal text")
	}
	if hostStyle(dead, hcStatus).Dot != colGray || hostStyle(dead, hcIP).Fg != colGray {
		t.Error("dead: gray dot and dim text")
	}
	if hostStyle(pend, hcStatus).Dot != colBlue {
		t.Error("pending: blue dot")
	}
	if hostStyle(alive, hcIP).Dot.A != 0 {
		t.Error("dot only on status column")
	}
}

func TestHostCellDead(t *testing.T) {
	d := res("192.0.2.2", false, false)
	d.Vendor = "X"
	if hostCell(d, hcVendor) != "" || hostCell(d, hcIP) != "192.0.2.2" || hostCell(d, hcStatus) != "dead" {
		t.Error("dead hosts show only status and IP")
	}
}

func TestHostsJSONAndCSV(t *testing.T) {
	a := res("192.0.2.10", true, false)
	a.Hostname, a.OpenPorts = "alice.example.com", []int{22, 80}
	b := res("192.0.2.9", false, false)
	data, err := hostsJSON([]scan.Result{a, b})
	if err != nil {
		t.Fatal(err)
	}
	var got []hostJSON
	if err := json.Unmarshal(data, &got); err != nil || len(got) != 2 {
		t.Fatalf("json: %v %s", err, data)
	}
	if got[0].IP != "192.0.2.10" || got[0].Hostname != "alice.example.com" || !reflect.DeepEqual(got[0].Ports, []int{22, 80}) || got[1].Status != "dead" {
		t.Errorf("json: %+v", got)
	}
	c, err := hostsCSV([]scan.Result{a})
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(c)), "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[0], "Status,IP Address,Hostname") || !strings.Contains(lines[1], `"22, 80"`) {
		t.Errorf("csv: %q", c)
	}
}

func TestDecayAndAge(t *testing.T) {
	for _, tc := range []struct {
		age  time.Duration
		tint bool
		bg   uint8
	}{{time.Minute, false, 0}, {3 * time.Minute, true, 200}, {10 * time.Minute, true, 160}, {time.Hour, true, 190}} {
		s := decayStyle(tc.age)
		if (s.Bg.A != 0) != tc.tint || (tc.tint && s.Bg.B != tc.bg && s.Bg.G != tc.bg) {
			t.Errorf("decay(%v) = %+v", tc.age, s)
		}
	}
	now := time.Now()
	for d, want := range map[time.Duration]string{time.Second: "just now", 42 * time.Second: "42s", 7 * time.Minute: "7m", 3 * time.Hour: "3h"} {
		if got := fmtAge(now.Add(-d), now); got != want {
			t.Errorf("fmtAge(%v)=%q want %q", d, got, want)
		}
	}
}

func TestScanIssues(t *testing.T) {
	r := res("192.0.2.5", true, false)
	r.PortServices = []scan.PortService{{Port: 445, Details: map[string]string{"smb1": "true"}}}
	got := scanIssues([]scan.Result{r}, scan.ScanStats{ARPAnomalies: 2}, time.Now())
	if len(got) != 2 || got[0].Category != "ARP" || got[1].Address != "192.0.2.5" || got[1].Detail != "port 445" {
		t.Errorf("%+v", got)
	}
	if severityStyle("Warning").Fg != colAmber || severityStyle("Info").Fg.A != 0 {
		t.Error("severity colours")
	}
}

func TestScanIssuesTFTP(t *testing.T) {
	r := res("192.0.2.5", true, false)
	r.PortServices = []scan.PortService{{Port: 69, Proto: "udp", Details: map[string]string{"tftp_open": "true"}}}
	got := scanIssues([]scan.Result{r}, scan.ScanStats{}, time.Now())
	if len(got) != 1 || got[0].Severity != "Warning" || got[0].Detail != "port 69/udp" {
		t.Errorf("%+v", got)
	}
}

func TestTabOrderHelpers(t *testing.T) {
	s := []string{"a", "b", "c", "d"}
	moveItem(s, 0, 2)
	if !reflect.DeepEqual(s, []string{"b", "c", "a", "d"}) {
		t.Errorf("%v", s)
	}
	moveItem(s, 3, 1)
	if !reflect.DeepEqual(s, []string{"b", "d", "c", "a"}) {
		t.Errorf("%v", s)
	}
	for _, tc := range [][4]int{{0, 0, 2, 2}, {1, 0, 2, 0}, {2, 0, 2, 1}, {1, 3, 0, 2}, {3, 3, 0, 0}} {
		if got := followSelected(tc[0], tc[1], tc[2]); got != tc[3] {
			t.Errorf("followSelected(%d,%d,%d)=%d want %d", tc[0], tc[1], tc[2], got, tc[3])
		}
	}
	got := orderKeys([]string{"a", "b", "c"}, []string{"c", "x", "c", "a"})
	if !reflect.DeepEqual(got, []string{"c", "a", "b"}) {
		t.Errorf("%v", got)
	}
}

func TestCustomCommandAndIPLess(t *testing.T) {
	n, a := customCommand("putty -ssh %s", "192.0.2.1")
	if n != "putty" || !reflect.DeepEqual(a, []string{"-ssh", "192.0.2.1"}) {
		t.Error(n, a)
	}
	if n, _ := customCommand("  ", "x"); n != "" {
		t.Error("empty template")
	}
	if !ipLess("192.0.2.9", "192.0.2.10") || ipLess("192.0.2.10", "192.0.2.9") {
		t.Error("numeric IP order")
	}
}

func TestGridUpsertFlush(t *testing.T) {
	g := newGrid([]ui.Column{{Title: "A"}, {Title: "Last Seen"}}, "")
	g.decay = true
	now := time.Now()
	g.upsert("k", []string{"x"}, now)
	g.upsert("k", []string{"y"}, now)
	g.upsert("", []string{"z"}, now)
	g.upsert("", []string{"z"}, now)
	if len(g.rows) != 3 || g.rows[0].cells[0] != "y" || g.rows[0].cells[1] != "just now" {
		t.Errorf("%+v", g.rows)
	}
	g.age(now.Add(5 * time.Minute))
	if g.rows[0].cells[1] != "5m" {
		t.Errorf("age: %q", g.rows[0].cells[1])
	}
	g.reset([][]string{{"a", "b"}})
	if len(g.rows) != 1 || g.t.Len() != 1 {
		t.Error("reset")
	}
}
