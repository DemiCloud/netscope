package guidg

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/demicloud/netscope/internal/scan"
)

func TestParsePortList(t *testing.T) {
	got, err := parsePortList("443, 80 22,80")
	if err != nil || !reflect.DeepEqual(got, []int{22, 80, 443}) {
		t.Fatalf("got %v, %v", got, err)
	}
	for _, bad := range []string{"", "  ", "0", "70000", "http"} {
		if _, err := parsePortList(bad); err == nil {
			t.Errorf("%q: want error", bad)
		}
	}
}

func TestPortScanCmd(t *testing.T) {
	c, total, err := portScanCmd(" 192.0.2.5 ", 1, "22 80", "balanced", "r1")
	if err != nil || c.Cmd != "port-scan" || c.Target != "192.0.2.5" || total != 2 ||
		c.PortScan.Mode != "specific" || c.PortScan.RunID != "r1" {
		t.Fatalf("got %+v %d %v", c, total, err)
	}
	if _, total, _ := portScanCmd("192.0.2.5", 2, "", "", "r"); total != 65535 {
		t.Errorf("all total %d", total)
	}
	if _, _, err := portScanCmd("nope", 0, "", "", "r"); err == nil {
		t.Error("bad ip accepted")
	}
	if _, _, err := portScanCmd("192.0.2.5", 1, "", "", "r"); err == nil {
		t.Error("empty specific list accepted")
	}
}

func TestProbeCmd(t *testing.T) {
	p := &scan.DeepProbe{ID: "ssh"}
	c, port, err := probeCmd("192.0.2.5", " 22 ", p, "r")
	if err != nil || port != 22 || c.Probe.ExtProbeID != "ssh" || c.Target != "192.0.2.5" {
		t.Fatalf("got %+v %d %v", c, port, err)
	}
	if _, _, err := probeCmd("192.0.2.5", "22", nil, "r"); err == nil {
		t.Error("nil probe accepted")
	}
	if _, _, err := probeCmd("", "22", p, "r"); err == nil {
		t.Error("empty ip accepted")
	}
	if _, _, err := probeCmd("192.0.2.5", "0", p, "r"); err == nil {
		t.Error("port 0 accepted")
	}
}

func TestGroupProbes(t *testing.T) {
	ps := []scan.DeepProbe{{Group: "B", Name: "y"}, {Group: "A", Name: "z"}, {Group: "B", Name: "x"}}
	g := groupProbes(ps)
	if len(g) != 2 || g[0].Name != "A" || !reflect.DeepEqual(g[1].Probes, []int{2, 0}) {
		t.Fatalf("got %+v", g)
	}
}

func TestNextProbePort(t *testing.T) {
	if nextProbePort("", 0, 22) != "22" || nextProbePort("22", 22, 80) != "80" || nextProbePort("2222", 22, 80) != "2222" {
		t.Fatal("nextProbePort")
	}
}

func TestElapsedText(t *testing.T) {
	for d, want := range map[time.Duration]string{3 * time.Second: "3s", 60 * time.Second: "1m", 95 * time.Second: "1m 35s"} {
		if got := elapsedText(d); got != want {
			t.Errorf("%v: %q want %q", d, got, want)
		}
	}
}

func TestPortScanText(t *testing.T) {
	if got := portScanCopyText([]int{22}); !strings.HasPrefix(got, "Port\tService\n22\t") {
		t.Errorf("copy text %q", got)
	}
	if got := portScanStatus(true, 5, 10, 2, time.Second, false); !strings.Contains(got, "5/10") {
		t.Errorf("status %q", got)
	}
	if got := portScanStatus(false, 0, 10, 0, time.Second, false); !strings.Contains(got, "no open ports") {
		t.Errorf("status %q", got)
	}
}

func TestWorkState(t *testing.T) {
	s := newWorkState()
	now := time.Now()
	s.apply(&scan.ServiceMsg{WorkUpdate: &scan.WorkItem{IP: "192.0.2.1", State: scan.WorkQueued}}, now)
	s.apply(&scan.ServiceMsg{WorkUpdate: &scan.WorkItem{IP: "192.0.2.2", State: scan.WorkRunning}}, now)
	s.apply(&scan.ServiceMsg{WorkUpdate: &scan.WorkItem{IP: "192.0.2.1", State: scan.WorkDone}}, now)
	s.apply(&scan.ServiceMsg{WorkerStatus: &scan.WorkerStatus{Name: "ARP poll", Running: true}}, now)
	if q, r, f := s.counts(); q != 0 || r != 1 || f != 1 {
		t.Fatalf("counts %d %d %d", q, r, f)
	}
	if s.expire(now.Add(5 * time.Second)) {
		t.Error("expired early")
	}
	if !s.expire(now.Add(workExpire)) || len(s.qorder) != 1 || s.qorder[0] != "192.0.2.2" {
		t.Errorf("expiry: %v", s.qorder)
	}
	if c := workerCells(s.workers["ARP poll"]); c[1] != "Running" || c[2] != emDash {
		t.Errorf("cells %v", c)
	}
}

func TestTraceCmd(t *testing.T) {
	c, err := traceCmd(" 192.0.2.9 ", 7)
	if err != nil || c.Cmd != "traceroute" || c.Target != "192.0.2.9" || c.Trace == nil || c.Trace.RunID != 7 {
		t.Fatalf("got %+v %v", c, err)
	}
	for _, bad := range []string{"", "nope"} {
		if _, err := traceCmd(bad, 1); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if c, err := traceCmd("2001:db8::1", 1); err != nil || c.Target != "2001:db8::1" {
		t.Errorf("IPv6 target rejected: %+v %v", c, err)
	}
}

func TestTraceCellsAndStatus(t *testing.T) {
	h := scan.TraceHop{TTL: 3, Addr: "198.51.100.1", Sent: 3, Got: 2, MinMs: 1, AvgMs: 2, MaxMs: 3, DeltaMs: -25,
		Flags: []string{scan.TraceFlagInversion}}
	c := traceCells(h)
	if c[0] != "3" || c[1] != "198.51.100.1" || c[6] != "-25.0" || !strings.Contains(c[7], "RTT drops") || !strings.Contains(c[7], "2/3") {
		t.Errorf("cells %q", c)
	}
	to := traceCells(scan.TraceHop{TTL: 4, Sent: 3, Flags: []string{scan.TraceFlagTimeout}})
	if to[1] != "*" || to[3] != emDash || !strings.Contains(to[7], "no reply") {
		t.Errorf("timeout cells %q", to)
	}
	if s := traceStatus(false, 5, true, "", time.Second, false); !strings.Contains(s, "reached in 5") {
		t.Errorf("status %q", s)
	}
	if s := traceStatus(false, 1, false, "needs root", time.Second, false); !strings.Contains(s, "needs root") {
		t.Errorf("status %q", s)
	}
	if !strings.HasPrefix(traceCopyText([]scan.TraceHop{h}), "Hop\t") {
		t.Error("copy header")
	}
}
