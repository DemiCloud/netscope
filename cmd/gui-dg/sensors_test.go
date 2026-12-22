package guidg

import (
	"strings"
	"testing"
	"time"

	"github.com/demicloud/net-scope/internal/config"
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
	ok := config.SensorConfig{Name: "gw", SSH: "ssh://admin@192.0.2.2:2222", RemoteCommand: "/usr/local/bin/net-scope"}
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

func TestValidateTLSSensor(t *testing.T) {
	pin := strings.Repeat("ab", 32)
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
