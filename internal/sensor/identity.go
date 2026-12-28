package sensor

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strings"
	"time"
	"unicode"

	demibase "github.com/DemiCloud/DemiBase"
)

// LoadOrCreateKey returns the persistent ECDSA P-256 identity key at path,
// creating it (PKCS#8 PEM, mode 0600, parent directory 0700) if it does not
// exist. On unix an existing key readable by group or others is refused.
func LoadOrCreateKey(path string) (*ecdsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return nil, err
		}
		pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
		if err := demibase.WriteFile(path, pemBytes, 0o600); err != nil {
			return nil, err
		}
		return key, nil
	}
	if err != nil {
		return nil, err
	}
	if err := demibase.CheckPrivate(path); err != nil {
		return nil, fmt.Errorf("%s is accessible by other users (restrict it to the owner): %w", path, err)
	}
	blk, _ := pem.Decode(data)
	if blk == nil {
		return nil, fmt.Errorf("%s: not a PEM key", path)
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	ek, ok := k.(*ecdsa.PrivateKey)
	if !ok || ek.Curve != elliptic.P256() {
		return nil, fmt.Errorf("%s: not an ECDSA P-256 key", path)
	}
	return ek, nil
}

// Certificate builds a self-signed certificate for key. Trust is by SPKI pin,
// so the certificate itself carries no meaning beyond carrying the public key.
func Certificate(key *ecdsa.PrivateKey, cn string) (tls.Certificate, error) {
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// pinBytes is how much of the SHA-256 a pin keeps: 128 bits, 32 hex
// characters, short enough to compare and paste by hand.
const pinBytes = 16

// SPKIPin returns the pin of the key: the first 128 bits of the SHA-256 of its
// DER SubjectPublicKeyInfo, in hex.
func SPKIPin(key *ecdsa.PublicKey) (string, error) {
	spki, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return "", err
	}
	return pinOf(spki), nil
}

func pinOf(spki []byte) string {
	sum := sha256.Sum256(spki)
	return hex.EncodeToString(sum[:pinBytes])
}

// ValidPin reports whether s is a canonical pin (32 lowercase hex characters).
func ValidPin(s string) bool {
	if len(s) != pinBytes*2 || s != strings.ToLower(s) {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// NormalizePin lowercases s and drops spaces, dashes, colons and quotes, so a
// pin may be written in groups ("ab12 cd34 ...") or pasted with its quotes.
func NormalizePin(s string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case ' ', '-', ':', '\t', '\n', '\r', '"', '\'', '`':
			return -1
		}
		return unicode.ToLower(r)
	}, s)
}

// FormatPin groups a pin in fours for display and copying.
func FormatPin(p string) string {
	var b strings.Builder
	for i := 0; i < len(p); i += 4 {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(p[i:min(i+4, len(p))])
	}
	return b.String()
}
