package guidg

import (
	"context"
	"errors"
	"net"
	"path/filepath"

	"github.com/demicloud/netscope/internal/config"
	"github.com/demicloud/netscope/internal/sensor"
)

// clientKeyPath is this computer's persistent TLS client identity, a 0600
// file in the per-user state directory (the same on every OS).
func clientKeyPath() (string, error) {
	d := config.StateDir()
	if d == "" {
		return "", errors.New("no per-user state directory available for the client key")
	}
	return filepath.Join(d, "client-key.pem"), nil
}

// tlsTransport reaches a paired sensor daemon over mutual TLS, optionally
// through a SOCKS5 proxy. Like sshTransport it lives apart from service.go.
type tlsTransport struct{ ep sensor.Endpoint }

func newTLSTransport(s config.SensorConfig) *tlsTransport {
	return &tlsTransport{ep: sensor.Endpoint{Addr: s.TLS, Pin: s.Pin, Socks: s.Socks}}
}

// Open dials in the background. elevated is ignored: the daemon's privileges
// are fixed by whoever started it.
func (t *tlsTransport) Open(bool) (func() (net.Conn, error), error) {
	if err := validateTLSEndpoint(t.ep); err != nil {
		return nil, err
	}
	path, err := clientKeyPath()
	if err != nil {
		return nil, err
	}
	key, err := sensor.LoadOrCreateKey(path)
	if err != nil {
		return nil, err
	}
	type res struct {
		c   net.Conn
		err error
	}
	ch := make(chan res, 1)
	go func() {
		c, err := sensor.DialTLS(context.Background(), t.ep, key)
		ch <- res{c, err}
	}()
	return func() (net.Conn, error) {
		r := <-ch
		return r.c, r.err
	}, nil
}

// validateTLSEndpoint checks the saved address, pin and proxy.
func validateTLSEndpoint(ep sensor.Endpoint) error {
	if h, p, err := net.SplitHostPort(ep.Addr); err != nil || h == "" || p == "" {
		return errors.New("TLS address must be host:port")
	}
	if !sensor.ValidPin(ep.Pin) {
		return errors.New("sensor fingerprint must be 32 hex characters (pair the sensor to get it)")
	}
	if ep.Socks != "" {
		if h, p, err := net.SplitHostPort(ep.Socks); err != nil || h == "" || p == "" {
			return errors.New("SOCKS5 proxy must be host:port")
		}
	}
	return nil
}
