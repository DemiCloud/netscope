package guidg

import (
	"strings"
	"testing"
	"time"

	"github.com/demicloud/netscope/internal/config"
)

func TestReconnectDelay(t *testing.T) {
	want := []time.Duration{2, 4, 8, 16, 30, 30}
	for i, w := range want {
		if got := reconnectDelay(i); got != w*time.Second && !(w == 30 && got == 30*time.Second) {
			t.Errorf("delay(%d)=%v want %vs", i, got, w)
		}
	}
}

func TestValidateSensor(t *testing.T) {
	list := []config.SensorConfig{{Name: "fw", SSH: "root@192.0.2.1"}}
	ok := config.SensorConfig{Name: "gw", SSH: "ssh://admin@192.0.2.2:2222", RemoteCommand: "/usr/local/bin/netscope"}
	if err := validateSensor(list, -1, ok); err != nil {
		t.Fatal(err)
	}
	bad := []config.SensorConfig{
		{SSH: "a@b"},
		{Name: "This Computer", SSH: "a@b"},
		{Name: "FW", SSH: "a@b"},
		{Name: "x", SSH: "-oProxyCommand=evil"},
		{Name: "x", SSH: "a@b", RemoteCommand: "x; rm -rf /"},
	}
	for _, s := range bad {
		if validateSensor(list, -1, s) == nil {
			t.Errorf("accepted %+v", s)
		}
	}
	if err := validateSensor(list, 0, config.SensorConfig{Name: "fw", SSH: "a@b"}); err != nil {
		t.Errorf("editing own name: %v", err)
	}
}

func TestSensorStatusVia(t *testing.T) {
	s := &Service{Label: "fw", Via: "SSH"}
	if got := sensorStatus(s, false); got != "Sensor: starting" {
		t.Fatal(got)
	}
	if s.Via != "SSH" {
		t.Fatal("via")
	}
}

func TestTLSSensorDefaults(t *testing.T) {
	pin := strings.Repeat("ab", 16)
	s := tlsSensor(" ", "192.0.2.10", pin, "")
	if s.TLS != "192.0.2.10:7443" || s.Name != "192.0.2.10" {
		t.Errorf("defaults: %+v", s)
	}
	if err := validateSensor(nil, -1, s); err != nil {
		t.Errorf("validate: %v", err)
	}
	want := "[[authorized_clients]]\nname = \"alice\"\nfingerprint = \"abcd\"\n"
	if got := authorizedClient("alice", "abcd"); got != want {
		t.Errorf("config entry: %q", got)
	}
}

func TestValidateTLSSensor(t *testing.T) {
	pin := strings.Repeat("ab", 16)
	ok := config.SensorConfig{Name: "fw", TLS: "192.0.2.1:4000", Pin: pin, Socks: "127.0.0.1:1080"}
	if err := validateSensor(nil, -1, ok); err != nil {
		t.Fatal(err)
	}
	for _, s := range []config.SensorConfig{
		{Name: "x", TLS: "192.0.2.1", Pin: pin},
		{Name: "x", TLS: "192.0.2.1:4000", Pin: "abc"},
		{Name: "x", TLS: "192.0.2.1:4000", Pin: pin, Socks: "nohostport"},
		{Name: "x", TLS: "192.0.2.1:4000", SSH: "a@b", Pin: pin},
	} {
		if validateSensor(nil, -1, s) == nil {
			t.Errorf("accepted %+v", s)
		}
	}
}

func TestSensorIndex(t *testing.T) {
	list := []config.SensorConfig{{Name: "attic"}, {Name: "lab"}}
	for name, want := range map[string]int{"lab": 1, "attic": 0, "gone": -1, "": -1} {
		if got := sensorIndex(list, name); got != want {
			t.Errorf("sensorIndex(%q) = %d, want %d", name, got, want)
		}
	}
}
