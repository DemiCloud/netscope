package sensor

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/demicloud/netscope/internal/scan"
)

func TestStatusRoundTrip(t *testing.T) {
	hub := scan.NewHub(scan.EngineOptions{}, false)
	defer hub.Close()
	sock := filepath.Join(t.TempDir(), "s.sock")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go serveStatus(ctx, StatusSocket(sock), 0o600, hub, t.Logf)
	var st scan.SensorStatus
	var err error
	for i := 0; i < 50; i++ {
		if st, err = QueryStatus(sock); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	if st.Attached || st.Hosts != 0 || st.StartedAt == 0 {
		t.Fatalf("unexpected status %+v", st)
	}
}

func TestQueryStatusNoSensor(t *testing.T) {
	if _, err := QueryStatus(filepath.Join(t.TempDir(), "none.sock")); err == nil {
		t.Fatal("expected error")
	}
}
