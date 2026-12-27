package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestScanFormRoundTrip(t *testing.T) {
	c := Default()
	c.Sensors = []SensorConfig{{Name: "a", SSH: "host"}}
	c.DefaultMode = "gui"
	c.Scan.ProtocolHandlers = map[string]string{"ssh": "x %s"}
	got, err := c.Apply(NewScanForm(c))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, c) {
		t.Fatalf("round trip changed config:\n%+v\n%+v", got, c)
	}
}

func TestApplyKeepsUnrelatedAndEdits(t *testing.T) {
	c := Default()
	c.Sensors = []SensorConfig{{Name: "a", SSH: "host"}}
	f := NewScanForm(c)
	f.Timeout, f.Concurrency, f.Ports = " 500ms ", "64", "22, 80,,443"
	f.AllPorts, f.PingFirst = true, false
	f.ServiceMinConfidence = ""
	got, err := c.Apply(f)
	if err != nil {
		t.Fatal(err)
	}
	if got.Scan.Timeout != "500ms" || got.Scan.Concurrency != 64 || !reflect.DeepEqual(got.Scan.Ports, []int{22, 80, 443}) {
		t.Errorf("bad scan: %+v", got.Scan)
	}
	if !got.Scan.AllPorts || got.Scan.PingFirst || got.Scan.ServiceMinConfidence != 60 {
		t.Errorf("bad flags: %+v", got.Scan)
	}
	if len(got.Sensors) != 1 {
		t.Error("sensors lost")
	}
}

func TestApplyRejects(t *testing.T) {
	cases := map[string]func(*ScanForm){
		"Timeout":     func(f *ScanForm) { f.Timeout = "fast" },
		"Concurrency": func(f *ScanForm) { f.Concurrency = "0" },
		"Ports":       func(f *ScanForm) { f.Ports = "80, 70000" },
		"Broadcast":   func(f *ScanForm) { f.BroadcastListen = "x" },
		"SOCKS5":      func(f *ScanForm) { f.SOCKSProxy = "no-port" },
		"confidence":  func(f *ScanForm) { f.ServiceMinConfidence = "100" },
	}
	for want, mut := range cases {
		c := Default()
		f := NewScanForm(c)
		mut(&f)
		if _, err := c.Apply(f); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v", want, err)
		}
	}
}

func TestWithProtocolHandlers(t *testing.T) {
	c := Default().WithProtocolHandlers(map[string]string{"ssh": " putty %s ", "rdp": "  "})
	if !reflect.DeepEqual(c.Scan.ProtocolHandlers, map[string]string{"ssh": "putty %s"}) {
		t.Errorf("got %v", c.Scan.ProtocolHandlers)
	}
	if c = c.WithProtocolHandlers(nil); c.Scan.ProtocolHandlers != nil {
		t.Error("empty set should be nil")
	}
}

func TestCloseSensorOnExitDefaultAndLegacy(t *testing.T) {
	if !Default().CloseSensorOnExit {
		t.Fatal("close_sensor_on_exit should default to on")
	}
	dir := t.TempDir()
	for legacy, want := range map[string]bool{"keep": false, "stop": true, "ask": true, "": true} {
		p := filepath.Join(dir, "c.toml")
		if err := os.WriteFile(p, []byte("close_sensor = \""+legacy+"\"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		c, err := loadFile(p)
		if err != nil || c.CloseSensorOnExit != want || c.CloseSensor != "" {
			t.Errorf("close_sensor=%q: on=%v legacy=%q err=%v, want on=%v", legacy, c.CloseSensorOnExit, c.CloseSensor, err, want)
		}
	}
}

func TestUpdateCheckDefaultAndOptOut(t *testing.T) {
	if !Default().Update.Check {
		t.Fatal("update check should default to on")
	}
	p := filepath.Join(t.TempDir(), "c.toml")
	for body, want := range map[string]bool{"": true, "[update]\ncheck = false\n": false} {
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		c, err := loadFile(p)
		if err != nil || c.Update.Check != want {
			t.Errorf("%q: check=%v err=%v, want %v", body, c.Update.Check, err, want)
		}
	}
}

func TestNotifyDefaultsOffAndOptIn(t *testing.T) {
	if Default().Notify.NewDevice {
		t.Fatal("notifications must default to off")
	}
	p := filepath.Join(t.TempDir(), "c.toml")
	for body, want := range map[string]bool{"": false, "[notify]\nnew_device = true\n": true} {
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		c, err := loadFile(p)
		if err != nil || c.Notify.NewDevice != want {
			t.Errorf("%q: new_device=%v err=%v, want %v", body, c.Notify.NewDevice, err, want)
		}
	}
}

func TestSaveToLeavesNoBackup(t *testing.T) {
	path := filepath.Join(t.TempDir(), File)
	cfg := Default()
	for i := 0; i < 2; i++ {
		if err := SaveTo(cfg, path); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(path + ".bak"); !os.IsNotExist(err) {
		t.Fatalf("backup file left behind: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
}

func TestApplyNotifyAndUpdateSettings(t *testing.T) {
	c := Default()
	f := NewScanForm(c)
	if f.NotifySettle != "120" || f.NotifyNewDevice || !f.CheckUpdates {
		t.Fatalf("form defaults: %+v", f)
	}
	f.NotifyNewDevice, f.CheckUpdates, f.NotifySettle = true, false, "30"
	got, err := c.Apply(f)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Notify.NewDevice || got.Notify.Settle != 30 || got.Update.Check {
		t.Fatalf("not applied: %+v %+v", got.Notify, got.Update)
	}
	for _, bad := range []string{"-1", "x", "99999"} {
		f.NotifySettle = bad
		if _, err := c.Apply(f); err == nil {
			t.Fatalf("settle %q accepted", bad)
		}
	}
}
