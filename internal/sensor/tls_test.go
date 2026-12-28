package sensor

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/demicloud/netscope/internal/scan"
)

type tlsFixture struct {
	addr  string
	pin   string
	store *Store
}

func newTLSFixture(t *testing.T) *tlsFixture {
	t.Helper()
	st := &Store{Dir: t.TempDir()}
	key, err := LoadOrCreateKey(st.KeyPath())
	if err != nil {
		t.Fatal(err)
	}
	pin, _ := SPKIPin(&key.PublicKey)
	hub := scan.NewHub(scan.EngineOptions{}, false)
	t.Cleanup(hub.Close)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	// Connection handlers can outlive ServeTLS; logging through t after the
	// test ends would panic, so drop log lines once cleanup has run.
	var logMu sync.Mutex
	finished := false
	logf := func(format string, args ...any) {
		logMu.Lock()
		defer logMu.Unlock()
		if !finished {
			t.Logf(format, args...)
		}
	}
	go func() { _ = ServeTLS(ctx, ln, key, st, hub, logf); close(done) }()
	t.Cleanup(func() {
		cancel()
		<-done
		logMu.Lock()
		finished = true
		logMu.Unlock()
	})
	return &tlsFixture{addr: ln.Addr().String(), pin: pin, store: st}
}

func clientKey(t *testing.T) (*ecdsa.PrivateKey, string) {
	t.Helper()
	k, err := LoadOrCreateKey(filepath.Join(t.TempDir(), "k.pem"))
	if err != nil {
		t.Fatal(err)
	}
	pin, _ := SPKIPin(&k.PublicKey)
	return k, pin
}

// readReady expects the sensor's Ready message.
func readReady(c net.Conn) error {
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	var m scan.ServiceMsg
	if err := json.NewDecoder(c).Decode(&m); err != nil {
		return err
	}
	if !m.Ready {
		return os.ErrInvalid
	}
	return nil
}

// attach dials and reads Ready; TLS 1.3 reports a refusal on the first read.
func (f *tlsFixture) attach(key *ecdsa.PrivateKey) (net.Conn, error) {
	c, err := DialTLS(context.Background(), Endpoint{Addr: f.addr, Pin: f.pin}, key)
	if err != nil {
		return nil, err
	}
	if err := readReady(c); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

func (f *tlsFixture) pair(t *testing.T, key *ecdsa.PrivateKey, name string) error {
	t.Helper()
	tok, _, err := f.store.NewToken()
	if err != nil {
		t.Fatal(err)
	}
	return Pair(context.Background(), PairingURI{Addr: f.addr, Pin: f.pin, Token: tok}, key, name, "")
}

func TestTLSPairedClientAccepted(t *testing.T) {
	f := newTLSFixture(t)
	key, pin := clientKey(t)
	if err := f.pair(t, key, "alice-laptop"); err != nil {
		t.Fatal(err)
	}
	l, _ := f.store.Clients()
	if len(l) != 1 || l[0].Pin != pin || l[0].Name != "alice-laptop" {
		t.Fatalf("clients %+v", l)
	}
	c, err := f.attach(key)
	if err != nil {
		t.Fatalf("paired client refused: %v", err)
	}
	c.Close()
}

func TestTLSUnpairedClientRejected(t *testing.T) {
	f := newTLSFixture(t)
	key, _ := clientKey(t)
	if c, err := f.attach(key); err == nil {
		c.Close()
		t.Fatal("unpaired client attached")
	}
}

func TestTLSRevokedClientRejectedAndDropped(t *testing.T) {
	f := newTLSFixture(t)
	key, pin := clientKey(t)
	if err := f.pair(t, key, "bob"); err != nil {
		t.Fatal(err)
	}
	live, err := f.attach(key)
	if err != nil {
		t.Fatal(err)
	}
	defer live.Close()
	if _, err := f.store.Revoke(pin[:8]); err != nil {
		t.Fatal(err)
	}
	// The live session is dropped by the revocation watcher.
	_ = live.SetReadDeadline(time.Now().Add(revokePoll*3 + 2*time.Second))
	br := bufio.NewReader(live)
	for {
		if _, err := br.ReadBytes('\n'); err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				t.Fatal("revoked session was not dropped")
			}
			break
		}
	}
	if c, err := f.attach(key); err == nil {
		c.Close()
		t.Fatal("revoked client re-attached")
	}
}

func TestTLSWrongPinRefused(t *testing.T) {
	f := newTLSFixture(t)
	key, _ := clientKey(t)
	bad := strings.Repeat("ab", 32)
	if _, err := DialTLS(context.Background(), Endpoint{Addr: f.addr, Pin: bad}, key); err == nil || !strings.Contains(err.Error(), "fingerprint") {
		t.Fatalf("wrong pin accepted: %v", err)
	}
	// Pairing against a wrong pin must not send, and so not burn, the token.
	tok, _, _ := f.store.NewToken()
	if err := Pair(context.Background(), PairingURI{Addr: f.addr, Pin: bad, Token: tok}, key, "x", ""); err == nil {
		t.Fatal("paired against wrong pin")
	}
	if !f.store.ConsumeToken(tok) {
		t.Fatal("token was consumed by a pin-mismatched attempt")
	}
}

func TestTLSTokenSingleUseAndBogus(t *testing.T) {
	f := newTLSFixture(t)
	k1, _ := clientKey(t)
	k2, _ := clientKey(t)
	tok, _, _ := f.store.NewToken()
	u := PairingURI{Addr: f.addr, Pin: f.pin, Token: tok}
	if err := Pair(context.Background(), u, k1, "one", ""); err != nil {
		t.Fatal(err)
	}
	if err := Pair(context.Background(), u, k2, "two", ""); err == nil {
		t.Fatal("token reused")
	}
	u.Token = strings.Repeat("0", 32)
	if err := Pair(context.Background(), u, k2, "two", ""); err == nil {
		t.Fatal("bogus token accepted")
	}
	if l, _ := f.store.Clients(); len(l) != 1 {
		t.Fatalf("clients %+v", l)
	}
}

func TestTokenExpiry(t *testing.T) {
	st := &Store{Dir: t.TempDir()}
	tok, _, err := st.NewToken()
	if err != nil {
		t.Fatal(err)
	}
	p := []pendingToken{{Hash: tokenHash(tok), Expires: time.Now().Add(-time.Second)}}
	b, _ := json.Marshal(p)
	if err := os.WriteFile(filepath.Join(st.Dir, pendingFile), b, 0o600); err != nil {
		t.Fatal(err)
	}
	if st.ConsumeToken(tok) {
		t.Fatal("expired token accepted")
	}
}

func TestTLSPairChannelServesNoSession(t *testing.T) {
	f := newTLSFixture(t)
	key, _ := clientKey(t)
	c, err := dialTLS(context.Background(), Endpoint{Addr: f.addr, Pin: f.pin}, key, PairALPN)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = c.Write([]byte("{\"cmd\":\"scan\"}\n"))
	var m scan.ServiceMsg
	if err := json.NewDecoder(c).Decode(&m); err == nil && m.Ready {
		t.Fatal("pair channel served a session")
	}
}

func TestTLSFailureRateLimit(t *testing.T) {
	f := newTLSFixture(t)
	key, _ := clientKey(t)
	u := PairingURI{Addr: f.addr, Pin: f.pin, Token: strings.Repeat("1", 32)}
	for i := 0; i < failLimit; i++ {
		_ = Pair(context.Background(), u, key, "x", "")
	}
	if err := f.pair(t, key, "late"); err == nil {
		t.Fatal("blocked source still able to pair")
	}
}

func TestPairingURIRoundTrip(t *testing.T) {
	u := PairingURI{Addr: "192.0.2.1:4000", Pin: strings.Repeat("a1", 16), Token: strings.Repeat("0f", 16)}
	got, err := ParsePairingURI(u.String())
	if err != nil || got != u {
		t.Fatalf("%+v %v", got, err)
	}
	for _, bad := range []string{"", "http://x:1", "netscope://host?fingerprint=a&token=b", "netscope://h:1?fingerprint=" + u.Pin + "&token=zz"} {
		if _, err := ParsePairingURI(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestKeyPermissionsAndReload(t *testing.T) {
	p := filepath.Join(t.TempDir(), "d", "k.pem")
	k1, err := LoadOrCreateKey(p)
	if err != nil {
		t.Fatal(err)
	}
	k2, err := LoadOrCreateKey(p)
	if err != nil || !k1.Equal(k2) {
		t.Fatalf("reload: %v", err)
	}
	if os.PathSeparator == '/' {
		if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
			t.Errorf("mode %v", fi.Mode().Perm())
		}
		_ = os.Chmod(p, 0o644)
		if _, err := LoadOrCreateKey(p); err == nil {
			t.Error("world-readable key accepted")
		}
	}
}

func TestRevokeSelectors(t *testing.T) {
	st := &Store{Dir: t.TempDir()}
	a, b := strings.Repeat("ab", 16), "ab"+strings.Repeat("cd", 15)
	_ = st.AddClient("one", a)
	_ = st.AddClient("two", b)
	if _, err := st.Revoke("abab"); err == nil {
		t.Error("short prefix accepted")
	}
	if _, err := st.Revoke("nobody"); err == nil {
		t.Error("unknown accepted")
	}
	if c, err := st.Revoke("one"); err != nil || c.Pin != a {
		t.Errorf("revoke by name: %v", err)
	}
}

func TestProbePin(t *testing.T) {
	f := newTLSFixture(t)
	key, _ := clientKey(t)
	got, err := ProbePin(context.Background(), f.addr, "", key)
	if err != nil || got != f.pin {
		t.Fatalf("ProbePin = %q, %v; want %q", got, err, f.pin)
	}
}
