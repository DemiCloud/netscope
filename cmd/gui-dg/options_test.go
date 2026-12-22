package guidg

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DemiCloud/DemiGlass/ui"
	"github.com/demicloud/net-scope/internal/config"
	"github.com/demicloud/net-scope/internal/scan"
)

func TestRestartChanged(t *testing.T) {
	a := config.Config{}
	b := a
	b.Scan.Timeout = "5s"
	b.Scan.Concurrency = 9
	if got := restartChanged(a, b); len(got) != 0 {
		t.Fatalf("live settings flagged: %v", got)
	}
	b.Scan.DefaultTarget = "192.0.2.0/24"
	b.Scan.SOCKSProxy = "198.51.100.1:1080"
	b.Scan.BroadcastListen = "3s"
	if got := restartChanged(a, b); len(got) != 3 {
		t.Fatalf("got %v", got)
	}
}

func TestSettingsFormRoundTrip(t *testing.T) {
	cfg := config.Config{}
	cfg.Scan.Timeout, cfg.Scan.Concurrency, cfg.Scan.Ports = "2s", 7, []int{80, 443}
	cfg.Scan.ThrottlePreset = scan.ThrottlePolite
	cfg.Sensors = []config.SensorConfig{{Name: "a", SSH: "u@example.com"}}
	b := &settingsForm{w: &window{cfg: cfg}}
	b.load(config.NewScanForm(cfg))
	if b.preset != presetIndex(scan.ThrottlePolite) {
		t.Fatalf("preset %d", b.preset)
	}
	b.concurrency.Text = "12"
	next, ok := b.validate()
	if !ok || next.Scan.Concurrency != 12 || next.Scan.ThrottlePreset != scan.ThrottlePolite || len(next.Sensors) != 1 {
		t.Fatalf("ok=%v cfg=%+v", ok, next)
	}
	b.timeout.Text = "soon"
	if _, ok := b.validate(); ok || !strings.HasPrefix(b.err, "Timeout") {
		t.Fatalf("expected timeout error, got %q", b.err)
	}
}

func TestHandlerRows(t *testing.T) {
	cfg := config.Config{}.WithProtocolHandlers(map[string]string{"ssh": "putty.exe -ssh %s", "http": " "})
	rows := handlerRows(cfg)
	if len(rows) != len(handlerProtocols) {
		t.Fatalf("rows %d", len(rows))
	}
	for _, r := range rows {
		switch r[0] {
		case "ssh":
			if r[1] != "22" || r[2] != "putty.exe -ssh %s" {
				t.Errorf("ssh row %v", r)
			}
		case "http":
			if r[2] != "OS default" {
				t.Errorf("http row %v", r)
			}
		}
	}
}

func TestSortedByIPAndWriteScan(t *testing.T) {
	rs := []scan.Result{{IP: net.ParseIP("192.0.2.10")}, {IP: net.ParseIP("192.0.2.9")}, {IP: net.ParseIP("10.0.0.1")}}
	got := sortedByIP(rs)
	if got[0].IP.String() != "10.0.0.1" || got[1].IP.String() != "192.0.2.9" || got[2].IP.String() != "192.0.2.10" {
		t.Fatalf("order %v %v %v", got[0].IP, got[1].IP, got[2].IP)
	}
	if rs[0].IP.String() != "192.0.2.10" {
		t.Fatal("input mutated")
	}
	dir := t.TempDir()
	for _, kind := range []string{"json", "csv"} {
		p := filepath.Join(dir, "scan."+kind)
		if err := writeScan(p, kind, got); err != nil {
			t.Fatal(err)
		}
		b, _ := os.ReadFile(p)
		if !strings.Contains(string(b), "192.0.2.9") {
			t.Errorf("%s export lacks host: %s", kind, b)
		}
	}
}

// saveState must keep what other front-ends wrote to the state file.
func TestSaveStateKeepsColumns(t *testing.T) {
	dir := t.TempDir()
	state := config.State{Columns: map[string]config.TabColumnState{"hosts": {}}}
	w := &window{}
	w.saveState(dir, state, &ui.WindowState{})
	got := config.LoadState(dir)
	if _, ok := got.Columns["hosts"]; !ok {
		t.Fatalf("columns lost: %+v", got)
	}
	if got.Layouts[windowKey] == "" {
		t.Fatal("window geometry not saved")
	}
}
