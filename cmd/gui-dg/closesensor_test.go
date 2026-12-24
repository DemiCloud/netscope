package guidg

import (
	"testing"

	"github.com/demicloud/net-scope/internal/config"
)

func TestCloseRequestWithoutDaemonClosesAtOnce(t *testing.T) {
	for _, on := range []bool{true, false} {
		w := &window{local: &Service{}, cfg: config.Config{CloseSensorOnExit: on}}
		if w.stopLocal() {
			t.Errorf("close_sensor_on_exit=%v: would stop a daemon that is not attached", on)
		}
		if !w.onCloseRequest() {
			t.Fatal("close vetoed although no daemon is attached")
		}
	}
}
