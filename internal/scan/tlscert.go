package scan

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)

// certDetails summarises a peer certificate as service observations. It only
// reads a certificate the banner probe's handshake already received. The
// tls_flags value lists security findings: self-signed, expired, not-yet-valid,
// weak-key (RSA under 2048 bits, EC under 224) and weak-sig (MD5 or SHA-1).
func certDetails(c *x509.Certificate, now time.Time) map[string]string {
	d := map[string]string{
		"tls_not_before": c.NotBefore.UTC().Format("2006-01-02"),
		"tls_not_after":  c.NotAfter.UTC().Format("2006-01-02"),
		"tls_key":        certKey(c),
		"tls_serial":     c.SerialNumber.Text(16),
	}
	sum := sha256.Sum256(c.Raw)
	d["tls_sha256"] = hex.EncodeToString(sum[:])
	if s := cleanASCII(c.Subject.CommonName); s != "" {
		d["tls_subject"] = s
	}
	if s := cleanASCII(c.Issuer.String()); s != "" {
		d["tls_issuer"] = s
	}
	if len(c.DNSNames) > 0 {
		sans := make([]string, 0, len(c.DNSNames))
		for _, n := range c.DNSNames {
			sans = append(sans, cleanASCII(n))
		}
		d["tls_sans"] = strings.Join(sans, ", ")
	}
	if f := certFlags(c, now); len(f) > 0 {
		d["tls_flags"] = strings.Join(f, ", ")
	}
	return d
}

func certKey(c *x509.Certificate) string {
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d", k.N.BitLen())
	case *ecdsa.PublicKey:
		return fmt.Sprintf("ECDSA %d", k.Curve.Params().BitSize)
	case ed25519.PublicKey:
		return "Ed25519"
	}
	return c.PublicKeyAlgorithm.String()
}

func certFlags(c *x509.Certificate, now time.Time) []string {
	var f []string
	if bytes.Equal(c.RawSubject, c.RawIssuer) {
		f = append(f, "self-signed")
	}
	switch {
	case now.After(c.NotAfter):
		f = append(f, "expired")
	case now.Before(c.NotBefore):
		f = append(f, "not-yet-valid")
	}
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		if k.N.BitLen() < 2048 {
			f = append(f, "weak-key")
		}
	case *ecdsa.PublicKey:
		if k.Curve.Params().BitSize < 224 {
			f = append(f, "weak-key")
		}
	}
	switch c.SignatureAlgorithm {
	case x509.MD2WithRSA, x509.MD5WithRSA, x509.SHA1WithRSA, x509.ECDSAWithSHA1, x509.DSAWithSHA1:
		f = append(f, "weak-sig")
	}
	return f
}
