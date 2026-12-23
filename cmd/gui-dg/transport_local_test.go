package guidg

import (
	"net"
	"path/filepath"
	"runtime"
	"testing"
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
