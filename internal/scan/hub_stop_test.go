package scan

import (
	"bufio"
	"encoding/json"
	"net"
	"testing"
	"time"
)

func attachLocalT(t *testing.T, h *Hub) *hubClientT {
	t.Helper()
	cl, sv := net.Pipe()
	c := &hubClientT{t: t, conn: cl, dec: json.NewDecoder(bufio.NewReader(cl)), done: make(chan error, 1)}
	go func() { c.done <- h.AttachLocal(sv) }()
	t.Cleanup(func() { cl.Close() })
	return c
}

func TestHubStopSensor(t *testing.T) {
	tests := []struct {
		name     string
		local    bool
		onStop   bool
		wantStop bool
	}{
		{"local peer with handler", true, true, true},
		{"remote peer refused", false, true, false},
		{"local peer without handler refused", true, false, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newTestHub(t, false)
			stopped := make(chan struct{}, 1)
			if tc.onStop {
				h.OnStop = func() { stopped <- struct{}{} }
			}
			var c *hubClientT
			if tc.local {
				c = attachLocalT(t, h)
			} else {
				c = attachT(t, h)
			}
			c.send(`{"cmd":"stop-sensor"}` + "\n")
			select {
			case <-stopped:
				if !tc.wantStop {
					t.Fatal("OnStop called, want refused")
				}
			case <-time.After(300 * time.Millisecond):
				if tc.wantStop {
					t.Fatal("OnStop not called")
				}
			}
		})
	}
}
