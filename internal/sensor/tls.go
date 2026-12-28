package sensor

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/demicloud/netscope/internal/scan"
)

const (
	tlsHandshakeTimeout = 10 * time.Second
	maxPairLine         = 1024
	maxUnpaired         = 16 // concurrent connections that have not authenticated
	failWindow          = 5 * time.Minute
	failLimit           = 8
	revokePoll          = 2 * time.Second
)

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

// ServeTLS serves mutually authenticated TLS 1.3 clients on ln until ctx is
// cancelled, handing paired clients to hub. Unpaired clients can only present
// a pairing token. ServeTLS closes ln.
func ServeTLS(ctx context.Context, ln net.Listener, key *ecdsa.PrivateKey, store *Store, hub *scan.Hub, logf func(string, ...any)) error {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	cert, err := Certificate(key, "netscope-sensor")
	if err != nil {
		ln.Close()
		return err
	}
	s := &tlsServer{store: store, hub: hub, logf: logf, fails: map[string][]time.Time{}, live: map[*liveConn]struct{}{}, sem: make(chan struct{}, maxUnpaired)}
	s.cfg = &tls.Config{
		Certificates:           []tls.Certificate{cert},
		MinVersion:             tls.VersionTLS13,
		NextProtos:             []string{SessionALPN, PairALPN},
		SessionTicketsDisabled: true,
		ClientAuth:             tls.RequireAnyClientCert,
		// Enforced inside the handshake so an unpaired or revoked client never
		// reaches the session at all. Pairing clients are allowed through to
		// present a token and nothing else.
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("no client certificate")
			}
			switch cs.NegotiatedProtocol {
			case PairALPN:
				return nil
			case SessionALPN:
				pin := pinOf(cs.PeerCertificates[0].RawSubjectPublicKeyInfo)
				if store.IsPaired(pin) {
					return nil
				}
				// Logged here only: the peer gets a bare TLS alert.
				return errors.New("client is not paired (its fingerprint is " + FormatPin(pin) + ")")
			}
			return errors.New("unsupported protocol")
		},
	}
	go func() { <-ctx.Done(); ln.Close() }()
	go s.watchRevocations(ctx)
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go s.handle(c)
	}
}

type liveConn struct {
	pin  string
	conn net.Conn
}

type tlsServer struct {
	store *Store
	hub   *scan.Hub
	cfg   *tls.Config
	logf  func(string, ...any)
	sem   chan struct{}

	mu    sync.Mutex
	fails map[string][]time.Time // remote host -> recent failures
	live  map[*liveConn]struct{}
}

func remoteHost(c net.Conn) string {
	h, _, err := net.SplitHostPort(c.RemoteAddr().String())
	if err != nil {
		return c.RemoteAddr().String()
	}
	return h
}

// blocked reports whether host has too many recent failures.
func (s *tlsServer) blocked(host string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.recent(host)) >= failLimit
}

func (s *tlsServer) recent(host string) []time.Time {
	l := s.fails[host]
	cut := time.Now().Add(-failWindow)
	i := 0
	for i < len(l) && l[i].Before(cut) {
		i++
	}
	l = l[i:]
	if len(l) == 0 {
		delete(s.fails, host)
	} else {
		s.fails[host] = l
	}
	return l
}

func (s *tlsServer) fail(host, why string) {
	s.mu.Lock()
	if len(s.fails) < 4096 { // bound the table
		s.fails[host] = append(s.recent(host), time.Now())
	}
	s.mu.Unlock()
	s.logf("tls: refused %s: %s", host, why)
}

func (s *tlsServer) handle(raw net.Conn) {
	host := remoteHost(raw)
	if s.blocked(host) {
		raw.Close()
		return
	}
	select {
	case s.sem <- struct{}{}:
	default:
		raw.Close()
		return
	}
	released := false
	release := func() {
		if !released {
			released = true
			<-s.sem
		}
	}
	defer release()

	tc := tls.Server(raw, s.cfg)
	_ = raw.SetDeadline(time.Now().Add(tlsHandshakeTimeout))
	if err := tc.Handshake(); err != nil {
		s.fail(host, "handshake: "+err.Error())
		raw.Close()
		return
	}
	cs := tc.ConnectionState()
	pin := pinOf(cs.PeerCertificates[0].RawSubjectPublicKeyInfo)

	switch cs.NegotiatedProtocol {
	case PairALPN:
		s.pair(tc, host, pin)
		tc.Close()
	case SessionALPN:
		if !s.store.IsPaired(pin) { // revoked between verify and now
			s.fail(host, "client not paired")
			tc.Close()
			return
		}
		_ = raw.SetDeadline(time.Time{})
		release()
		lc := &liveConn{pin: pin, conn: tc}
		s.mu.Lock()
		s.live[lc] = struct{}{}
		s.mu.Unlock()
		s.logf("tls: client %s (%s) attaching", pin[:8], host)
		_ = s.hub.Attach(tc)
		s.mu.Lock()
		delete(s.live, lc)
		s.mu.Unlock()
	default:
		tc.Close()
	}
}

type pairReq struct {
	Token string `json:"token"`
	Name  string `json:"name"`
}

type pairResp struct {
	OK  bool   `json:"ok"`
	Err string `json:"err,omitempty"`
}

func (s *tlsServer) pair(tc *tls.Conn, host, pin string) {
	br := bufio.NewReaderSize(io.LimitReader(tc, maxPairLine+1), maxPairLine+1)
	line, err := br.ReadBytes('\n')
	var req pairReq
	if err != nil || len(line) > maxPairLine || json.Unmarshal(line, &req) != nil {
		s.fail(host, "bad pairing request")
		return
	}
	enc := json.NewEncoder(tc)
	if !s.store.ConsumeToken(req.Token) {
		s.fail(host, "bad or expired pairing token")
		_ = enc.Encode(pairResp{Err: "pairing refused"})
		return
	}
	if err := s.store.AddClient(req.Name, pin); err != nil {
		s.logf("tls: pairing %s: %v", host, err)
		_ = enc.Encode(pairResp{Err: "pairing failed on the sensor"})
		return
	}
	s.logf("tls: paired client %s (%s) from %s", pin[:8], cleanName(req.Name, pin), host)
	_ = enc.Encode(pairResp{OK: true})
}

// watchRevocations closes live sessions whose client has been revoked.
func (s *tlsServer) watchRevocations(ctx context.Context) {
	t := time.NewTicker(revokePoll)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		s.mu.Lock()
		var gone []*liveConn
		for lc := range s.live {
			gone = append(gone, lc)
		}
		s.mu.Unlock()
		for _, lc := range gone {
			if !s.store.IsPaired(lc.pin) {
				s.logf("tls: client %s revoked, dropping session", lc.pin[:8])
				lc.conn.Close()
			}
		}
	}
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

// ErrRefused is wrapped by the session error when the sensor does not trust
// this client; retrying cannot succeed until its config changes.
var ErrRefused = errors.New("sensor refused this client")

// Endpoint identifies a TLS sensor to dial.
type Endpoint struct {
	Addr  string // host:port
	Pin   string // expected SPKI pin of the sensor
	Socks string // optional SOCKS5 proxy host:port
}

// DialTLS connects to a paired sensor. The returned conn's Err method explains
// a refusal that TLS 1.3 only reports on first read.
func DialTLS(ctx context.Context, ep Endpoint, key *ecdsa.PrivateKey) (net.Conn, error) {
	return dialTLS(ctx, ep, key, SessionALPN)
}

// ProbePin connects to a sensor without trusting it and returns the pin of the
// key it presents, for the user to confirm (trust on first use, as ssh does).
// The connection is closed at once and carries no session.
func ProbePin(ctx context.Context, addr, socks string, key *ecdsa.PrivateKey) (string, error) {
	cert, err := Certificate(key, "netscope-client")
	if err != nil {
		return "", err
	}
	dial, err := scan.MakeDialFunc(socks)
	if err != nil {
		return "", err
	}
	if dial == nil {
		dial = (&net.Dialer{Timeout: 15 * time.Second}).DialContext
	}
	dctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	raw, err := dial(dctx, "tcp", addr)
	if err != nil {
		return "", err
	}
	defer raw.Close()
	tc := tls.Client(raw, &tls.Config{
		Certificates:       []tls.Certificate{cert},
		MinVersion:         tls.VersionTLS13,
		NextProtos:         []string{SessionALPN},
		ServerName:         "netscope-sensor",
		InsecureSkipVerify: true, //nolint:gosec // only reads the key; the caller asks the user to trust it
	})
	if err := tc.HandshakeContext(dctx); err != nil {
		return "", fmt.Errorf("tls handshake with %s: %w", addr, err)
	}
	pcs := tc.ConnectionState().PeerCertificates
	if len(pcs) == 0 {
		return "", errors.New("sensor presented no certificate")
	}
	return pinOf(pcs[0].RawSubjectPublicKeyInfo), nil
}

func dialTLS(ctx context.Context, ep Endpoint, key *ecdsa.PrivateKey, alpn string) (*tlsClientConn, error) {
	if !ValidPin(ep.Pin) {
		return nil, errors.New("sensor fingerprint is missing or malformed")
	}
	cert, err := Certificate(key, "netscope-client")
	if err != nil {
		return nil, err
	}
	dial, err := scan.MakeDialFunc(ep.Socks)
	if err != nil {
		return nil, err
	}
	if dial == nil {
		dial = (&net.Dialer{Timeout: 15 * time.Second}).DialContext
	}
	dctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	raw, err := dial(dctx, "tcp", ep.Addr)
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{
		Certificates:       []tls.Certificate{cert},
		MinVersion:         tls.VersionTLS13,
		NextProtos:         []string{alpn},
		ServerName:         "netscope-sensor",
		InsecureSkipVerify: true, //nolint:gosec // trust is the SPKI pin, checked below
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("sensor presented no certificate")
			}
			got := pinOf(cs.PeerCertificates[0].RawSubjectPublicKeyInfo)
			if subtle.ConstantTimeCompare([]byte(got), []byte(ep.Pin)) != 1 {
				return errors.New("sensor key does not match the saved fingerprint: possible impersonation")
			}
			if cs.NegotiatedProtocol != alpn {
				return errors.New("sensor does not speak " + alpn)
			}
			return nil
		},
	}
	tc := tls.Client(raw, cfg)
	if err := tc.HandshakeContext(dctx); err != nil {
		raw.Close()
		return nil, fmt.Errorf("tls handshake with %s: %w", ep.Addr, err)
	}
	return &tlsClientConn{Conn: tc}, nil
}

// tlsClientConn remembers the first read error so the GUI can show why a
// sensor closed the session (TLS 1.3 reports a rejected client certificate
// only when the client next reads).
type tlsClientConn struct {
	*tls.Conn
	mu  sync.Mutex
	err error
}

func (c *tlsClientConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if err != nil && err != io.EOF {
		c.mu.Lock()
		if c.err == nil {
			c.err = err
		}
		c.mu.Unlock()
	}
	return n, err
}

// Err returns the first read error, with a hint when the sensor refused us.
func (c *tlsClientConn) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err == nil {
		return nil
	}
	var oe *net.OpError
	if errors.As(c.err, &oe) && oe.Op == "remote error" {
		return fmt.Errorf("%w (not paired, or revoked): %w", ErrRefused, c.err)
	}
	return c.err
}

// Pair presents the one-time token from u to the sensor and, on success, the
// sensor stores key's public half as a paired client. The sensor's identity is
// verified against the pin in u before the token is sent.
func Pair(ctx context.Context, u PairingURI, key *ecdsa.PrivateKey, name, socks string) error {
	c, err := dialTLS(ctx, Endpoint{Addr: u.Addr, Pin: u.Pin, Socks: socks}, key, PairALPN)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(tlsHandshakeTimeout))
	if err := json.NewEncoder(c).Encode(pairReq{Token: u.Token, Name: name}); err != nil {
		return err
	}
	var r pairResp
	if err := json.NewDecoder(io.LimitReader(c, maxPairLine)).Decode(&r); err != nil {
		return fmt.Errorf("no reply from sensor: %w", err)
	}
	if !r.OK {
		if r.Err == "" {
			r.Err = "pairing refused"
		}
		return errors.New(r.Err)
	}
	return nil
}
