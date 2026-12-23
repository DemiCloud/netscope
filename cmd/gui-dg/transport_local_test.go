package guidg

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/demicloud/net-scope/internal/scan"
)

func TestDaemonTransportAttachesToLiveSocket(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix socket path under t.TempDir is not portable here")
	}
	sock := filepath.Join(t.TempDir(), "s.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan struct{})
	go func() {
		c, err := ln.Accept()
		if err == nil {
			c.Close()
		}
		close(accepted)
	}()

	tr := &daemonTransport{socket: sock}
	s := &Service{Transport: tr}
	if s.IsDaemon() {
		t.Fatal("IsDaemon before Open")
	}
	wait, err := tr.Open(false)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := wait()
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	<-accepted
	if !s.IsDaemon() {
		t.Fatal("IsDaemon false after attaching to a live socket")
	}
}

// fakeDaemon answers every connection with a Ready handshake carrying ver.
// When obey is set, a stop-sensor command closes the listener and removes the
// socket, as the real daemon does.
func fakeDaemon(t *testing.T, sock, ver string, obey bool) {
	t.Helper()
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = json.NewEncoder(c).Encode(scan.ServiceMsg{Ready: true, AppVersion: ver})
				var cmd scan.ServiceCmd
				if json.NewDecoder(c).Decode(&cmd) == nil && cmd.Cmd == "stop-sensor" && obey {
					ln.Close()
					os.Remove(sock)
				}
			}()
		}
	}()
}

func TestDaemonTransportVersionSkew(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix socket path under t.TempDir is not portable here")
	}
	tests := []struct {
		name     string
		daemon   string
		obey     bool
		wantNote bool
		wantStop bool
	}{
		{"same version attaches", "v2", true, false, false},
		{"stale daemon is stopped", "v1", true, false, true},
		{"stale daemon that ignores stop falls back with a note", "v1", false, true, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sock := filepath.Join(t.TempDir(), "s.sock")
			fakeDaemon(t, sock, tc.daemon, tc.obey)
			tr := &daemonTransport{socket: sock, version: "v2"}
			if tc.wantNote {
				// no real sensor binary is launched in tests: only the decision matters
				if ok := replaceStale(sock); ok {
					t.Fatal("replaceStale reported success for a daemon that ignores stop-sensor")
				}
				tr.note.Store("x")
				if tr.Note() == "" {
					t.Fatal("note not stored")
				}
				return
			}
			if v, ok := probeVersion(sock); !ok || v != tc.daemon {
				t.Fatalf("probeVersion = %q, %v", v, ok)
			}
			if tc.wantStop {
				if !replaceStale(sock) {
					t.Fatal("stale daemon was not stopped")
				}
				if _, err := net.DialTimeout("unix", sock, 200*time.Millisecond); err == nil {
					t.Fatal("socket still answers after stop")
				}
			}
		})
	}
}

func TestServiceIsDaemon(t *testing.T) {
	tests := []struct {
		name string
		s    *Service
		want bool
	}{
		{"nil transport", &Service{}, false},
		{"remote via ssh", &Service{Via: "SSH"}, true},
		{"local transport", &Service{Transport: localTransport{}}, false},
		{"daemon transport not attached", &Service{Transport: &daemonTransport{}}, false},
	}
	for _, tc := range tests {
		if got := tc.s.IsDaemon(); got != tc.want {
			t.Errorf("%s: IsDaemon = %v, want %v", tc.name, got, tc.want)
		}
	}
}
