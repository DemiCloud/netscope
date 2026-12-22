package guidg

import (
	"context"
	"net"

	"github.com/demicloud/net-scope/internal/config"
	"github.com/demicloud/net-scope/internal/sensor"
)

// sshTransport reaches a remote sensor daemon through the system ssh client
// ("net-scope sensor attach" on the far side). It lives apart from service.go
// so that file keeps importing only the stdlib and internal/scan.
type sshTransport struct{ target sensor.Target }

func newSSHTransport(s config.SensorConfig) *sshTransport {
	return &sshTransport{target: sensor.Target{SSH: s.SSH, RemoteCommand: s.RemoteCommand, RemoteSocket: s.RemoteSocket}}
}

// Open validates the target and dials in the background. elevated is ignored:
// the daemon's privileges are fixed by whoever started it.
func (t *sshTransport) Open(bool) (func() (net.Conn, error), error) {
	if _, err := t.target.Args(); err != nil {
		return nil, err
	}
	type res struct {
		c   net.Conn
		err error
	}
	ch := make(chan res, 1)
	go func() {
		c, err := sensor.DialSSH(context.Background(), t.target)
		ch <- res{c, err}
	}()
	return func() (net.Conn, error) {
		r := <-ch
		return r.c, r.err
	}, nil
}
