package guidg

import (
	"fmt"
	"net"
	"os"
	"sync/atomic"
	"time"

	"github.com/demicloud/net-scope/internal/sensor"
)

// daemonTransport attaches to the user's local sensor daemon, starting one
// when none answers, so a closed GUI can leave the sensor running and the next
// launch reattaches with state replay. Trust is the socket's file mode, the
// same boundary `net-scope sensor attach` relies on. An elevated sensor, or a
// daemon that cannot be started, falls back to the per-GUI child process.
type daemonTransport struct {
	socket   string // empty: sensor.DefaultSocket()
	attached atomic.Bool
}

func (t *daemonTransport) path() string {
	if t.socket != "" {
		return t.socket
	}
	return sensor.DefaultSocket()
}

// daemonAttached reports whether the live connection is a persistent daemon.
func (t *daemonTransport) daemonAttached() bool { return t.attached.Load() }

func (t *daemonTransport) Open(elevated bool) (func() (net.Conn, error), error) {
	t.attached.Store(false)
	if elevated {
		return localTransport{}.Open(true)
	}
	sock := t.path()
	if c, err := net.DialTimeout("unix", sock, 2*time.Second); err == nil {
		t.attached.Store(true)
		return func() (net.Conn, error) { return c, nil }, nil
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	if err := launchDaemon(exe, []string{"sensor", "serve", "--socket", sock}); err != nil {
		return localTransport{}.Open(false)
	}
	return func() (net.Conn, error) {
		deadline := time.Now().Add(10 * time.Second)
		for {
			c, err := net.DialTimeout("unix", sock, time.Second)
			if err == nil {
				t.attached.Store(true)
				return c, nil
			}
			if time.Now().After(deadline) {
				wait, lerr := localTransport{}.Open(false)
				if lerr != nil {
					return nil, fmt.Errorf("sensor daemon did not start: %w", err)
				}
				return wait()
			}
			time.Sleep(100 * time.Millisecond)
		}
	}, nil
}
