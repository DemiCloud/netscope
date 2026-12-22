package config

import (
	"path/filepath"
	"reflect"
	"testing"

	demibase "github.com/DemiCloud/DemiBase"
)

func TestSensorsRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.toml")
	cfg := Default()
	cfg.Sensors = []SensorConfig{
		{Name: "Gateway", SSH: "alice@gw.example.com"},
		{Name: "Lab", SSH: "ssh://bob@192.0.2.7:2222", RemoteCommand: "/usr/local/bin/net-scope", RemoteSocket: "/var/run/net-scope/sensor.sock"},
		{Name: "Remote", TLS: "192.0.2.9:4000", Pin: "ab", Socks: "127.0.0.1:1080"},
	}
	if err := SaveTo(cfg, p); err != nil {
		t.Fatal(err)
	}
	got := Default()
	if err := demibase.LoadTOML(p, &got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.Sensors, cfg.Sensors) {
		t.Fatalf("sensors changed: %+v", got.Sensors)
	}
}
