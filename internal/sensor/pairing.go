package sensor

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	demibase "github.com/DemiCloud/DemiBase"
)

const (
	// SessionALPN is negotiated by paired clients attaching to the sensor.
	SessionALPN = "netscope/1"
	// PairALPN is negotiated by a not-yet-paired client presenting a token.
	// It can do nothing except pair.
	PairALPN = "netscope-pair/1"
	// TokenTTL is how long a pairing token stays valid.
	TokenTTL = 10 * time.Minute

	clientsFile = "clients.json"
	pendingFile = "pairing.json"
	keyFile     = "sensor-key.pem"
	maxClients  = 256
	maxPending  = 16
)

// PairingURI is the one-time string printed by `sensor pair`:
// netscope://host:port?fingerprint=<spki-sha256-hex>&token=<128-bit-hex>.
type PairingURI struct {
	Addr  string // host:port
	Pin   string
	Token string
}

func (u PairingURI) String() string {
	q := url.Values{"fingerprint": {u.Pin}, "token": {u.Token}}
	return "netscope://" + u.Addr + "?" + q.Encode()
}

// ParsePairingURI parses and validates a pairing string.
func ParsePairingURI(s string) (PairingURI, error) {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil || u.Scheme != "netscope" || u.Host == "" {
		return PairingURI{}, errors.New("not a netscope:// pairing string")
	}
	host, port, err := net.SplitHostPort(u.Host)
	if err != nil || host == "" || port == "" {
		return PairingURI{}, errors.New("pairing string needs host:port")
	}
	p := PairingURI{Addr: u.Host, Pin: NormalizePin(u.Query().Get("fingerprint")), Token: u.Query().Get("token")}
	if !ValidPin(p.Pin) {
		return PairingURI{}, errors.New("pairing string has a bad fingerprint")
	}
	if b, err := hex.DecodeString(p.Token); err != nil || len(b) != 16 {
		return PairingURI{}, errors.New("pairing string has a bad token")
	}
	return p, nil
}

// Client is one paired client (identified by its SPKI pin).
type Client struct {
	Name  string    `json:"name"`
	Pin   string    `json:"fingerprint"`
	Added time.Time `json:"added"`
}

type pendingToken struct {
	Hash    string    `json:"hash"` // hex SHA-256 of the token
	Expires time.Time `json:"expires"`
}

// Store keeps the daemon's pairing state in its state directory: the paired
// clients and the outstanding one-time tokens. The CLI (pair, clients) and the
// daemon share it through the files, so revocation needs no running process.
type Store struct {
	Dir string
	// Authorized are clients declared in the daemon config. They are trusted
	// without pairing and cannot be revoked here; remove them from the config.
	Authorized []Client
	mu         sync.Mutex
}

// KeyPath is the daemon identity key inside the store.
func (s *Store) KeyPath() string { return filepath.Join(s.Dir, keyFile) }

func (s *Store) clientsLocked() ([]Client, error) {
	var l []Client
	if err := demibase.LoadJSON(filepath.Join(s.Dir, clientsFile), &l); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return l, nil
}

// Clients lists the paired clients.
func (s *Store) Clients() ([]Client, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.clientsLocked()
}

// IsPaired reports whether pin belongs to a paired client. An unreadable
// store means "not paired".
func (s *Store) IsPaired(pin string) bool {
	l, _ := s.Clients() // an unreadable store still honours the config
	l = append(l[:len(l):len(l)], s.Authorized...)
	for _, c := range l {
		if subtle.ConstantTimeCompare([]byte(c.Pin), []byte(pin)) == 1 {
			return true
		}
	}
	return false
}

// AddClient pairs a client; an existing entry with the same pin is renamed.
func (s *Store) AddClient(name, pin string) error {
	pin = NormalizePin(pin)
	if !ValidPin(pin) {
		return errors.New("bad fingerprint")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	l, err := s.clientsLocked()
	if err != nil {
		return err
	}
	out := l[:0:0]
	for _, c := range l {
		if c.Pin != pin {
			out = append(out, c)
		}
	}
	if len(out) >= maxClients {
		return errors.New("too many paired clients; revoke some first")
	}
	out = append(out, Client{Name: cleanName(name, pin), Pin: pin, Added: time.Now().UTC().Truncate(time.Second)})
	return demibase.SaveJSON(filepath.Join(s.Dir, clientsFile), out)
}

// Revoke removes the client whose name equals sel or whose pin starts with sel
// (at least 8 characters). An ambiguous selector removes nothing.
func (s *Store) Revoke(sel string) (Client, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l, err := s.clientsLocked()
	if err != nil {
		return Client{}, err
	}
	var hit []int
	for i, c := range l {
		if c.Name == sel || (len(sel) >= 8 && strings.HasPrefix(c.Pin, NormalizePin(sel))) {
			hit = append(hit, i)
		}
	}
	switch len(hit) {
	case 0:
		for _, a := range s.Authorized {
			if a.Name == sel || (len(sel) >= 8 && strings.HasPrefix(a.Pin, NormalizePin(sel))) {
				return Client{}, fmt.Errorf("%q is set in the config (authorized_clients); remove it there", sel)
			}
		}
		return Client{}, fmt.Errorf("no paired client matches %q", sel)
	case 1:
	default:
		return Client{}, fmt.Errorf("%q matches %d clients; use a longer fingerprint prefix", sel, len(hit))
	}
	c := l[hit[0]]
	out := append(append([]Client(nil), l[:hit[0]]...), l[hit[0]+1:]...)
	return c, demibase.SaveJSON(filepath.Join(s.Dir, clientsFile), out)
}

// NewToken creates a single-use pairing token valid for TokenTTL. Only its
// hash is stored.
func (s *Store) NewToken() (token string, expires time.Time, err error) {
	var b [16]byte
	if _, err = rand.Read(b[:]); err != nil {
		return
	}
	token = hex.EncodeToString(b[:])
	expires = time.Now().Add(TokenTTL).UTC().Truncate(time.Second)
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.pendingLocked()
	if len(p) >= maxPending {
		p = p[len(p)-maxPending+1:]
	}
	p = append(p, pendingToken{Hash: tokenHash(token), Expires: expires})
	return token, expires, demibase.SaveJSON(filepath.Join(s.Dir, pendingFile), p)
}

func tokenHash(t string) string {
	h := sha256.Sum256([]byte(t))
	return hex.EncodeToString(h[:])
}

// pendingLocked returns the unexpired tokens.
func (s *Store) pendingLocked() []pendingToken {
	var p []pendingToken
	_ = demibase.LoadJSON(filepath.Join(s.Dir, pendingFile), &p)
	out := p[:0:0]
	for _, t := range p {
		if time.Now().Before(t.Expires) {
			out = append(out, t)
		}
	}
	return out
}

// ConsumeToken reports whether token is valid and unexpired, and burns it.
func (s *Store) ConsumeToken(token string) bool {
	h := tokenHash(token)
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.pendingLocked()
	found := -1
	for i, t := range p {
		if subtle.ConstantTimeCompare([]byte(t.Hash), []byte(h)) == 1 {
			found = i
		}
	}
	if found < 0 {
		return false
	}
	p = append(p[:found:found], p[found+1:]...)
	return demibase.SaveJSON(filepath.Join(s.Dir, pendingFile), p) == nil
}

// cleanName reduces a client-supplied label to short printable text. It is
// only ever a label, never used as a path.
func cleanName(name, pin string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(name) {
		if r >= ' ' && r != 0x7f && b.Len() < 64 {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "client-" + pin[:8]
	}
	return b.String()
}
