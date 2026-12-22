package guidg

import (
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
