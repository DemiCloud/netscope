package guidg

import (
	"runtime"
	"testing"

	"github.com/demicloud/net-scope/internal/config"
)

func TestClosePolicy(t *testing.T) {
	askWant := ""
	if runtime.GOOS == "darwin" {
		askWant = closeStop // no close-request hook there, so never ask
	}
	tests := []struct {
		setting string
		want    string
	}{
		{"", askWant},
		{"ask", askWant},
		{"keep", closeKeep},
		{"stop", closeStop},
		{"bogus", askWant},
	}
	for _, tc := range tests {
		w := &window{cfg: config.Config{CloseSensor: tc.setting}}
		if got := w.closePolicy(); got != tc.want {
			t.Errorf("close_sensor=%q: policy %q, want %q", tc.setting, got, tc.want)
		}
	}
}

func TestCloseRequestWithoutDaemonClosesAtOnce(t *testing.T) {
	w := &window{local: &Service{}}
	if !w.onCloseRequest() {
		t.Fatal("close vetoed although no daemon is attached")
	}
}
