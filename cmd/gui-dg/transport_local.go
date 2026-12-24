package guidg

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"sync/atomic"
	"time"

	"github.com/demicloud/net-scope/internal/scan"
	"github.com/demicloud/net-scope/internal/sensor"
)

// daemonTransport attaches to the user's local sensor daemon, starting one
// when none answers, so a closed GUI can leave the sensor running and the next
// launch reattaches with state replay. Trust is the socket's file mode, the
// same boundary `net-scope sensor attach` relies on. An elevated sensor, or a
// daemon that cannot be started, falls back to the per-GUI child process.
type daemonTransport struct {
	socket   string // empty: sensor.DefaultSocket()
	version  string // this GUI's version; non-empty enables the skew check
	attached atomic.Bool
	note     atomic.Value // string: why the daemon was not used, for the status bar
}

// Note returns a warning about the last Open (empty when none).
func (t *daemonTransport) Note() string {
	s, _ := t.note.Load().(string)
	return s
}

// probeVersion reads the handshake of the daemon on sock and returns its
// AppVersion; ok is false when the peer did not answer with a Ready message.
func probeVersion(sock string) (v string, ok bool) {
	c, err := net.DialTimeout("unix", sock, 2*time.Second)
	if err != nil {
		return "", false
	}
	defer c.Close()
	hs := time.AfterFunc(5*time.Second, func() { c.Close() })
	defer hs.Stop()
	var m scan.ServiceMsg
	if err := json.NewDecoder(c).Decode(&m); err != nil || !m.Ready {
		return "", false
	}
	return m.AppVersion, true
}

// replaceStale stops a daemon whose version differs from this GUI's and waits
// for its socket to go away. It reports false when the daemon is still
// answering afterwards (an older daemon without stop-sensor).
func replaceStale(sock string) bool {
	c, err := net.DialTimeout("unix", sock, 2*time.Second)
	if err != nil {
		return true
	}
	_ = json.NewEncoder(c).Encode(scan.ServiceCmd{Cmd: "stop-sensor"})
	c.Close()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		p, err := net.DialTimeout("unix", sock, 500*time.Millisecond)
		if err != nil {
			return true
		}
		p.Close()
		time.Sleep(100 * time.Millisecond)
	}
	return false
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
	t.note.Store("")
	if elevated {
		return localTransport{}.Open(true)
	}
	sock := t.path()
	if t.version != "" {
		if v, ok := probeVersion(sock); ok && v != t.version {
			if !replaceStale(sock) {
				t.note.Store(fmt.Sprintf("sensor daemon is version %q, this GUI is %q, and it cannot be stopped; using a private sensor", v, t.version))
				return localTransport{}.Open(false)
			}
		}
	}
	if c, err := net.DialTimeout("unix", sock, 2*time.Second); err == nil {
		t.attached.Store(true)
		return func() (net.Conn, error) { return c, nil }, nil
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	if err := launchDaemon(exe, []string{"sensor", "serve", "--tray", "--socket", sock}); err != nil {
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
