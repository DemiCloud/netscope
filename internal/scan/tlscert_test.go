package scan

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"strings"
	"testing"
	"time"
)

func testCert(t *testing.T, cn string, notAfter time.Time) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(0x1234), Subject: pkix.Name{CommonName: cn},
		DNSNames: []string{cn}, NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestCertDetailsFlags(t *testing.T) {
	now := time.Now()
	d := certDetails(testCert(t, "device.example.org", now.Add(time.Hour)), now)
	if d["tls_flags"] != "self-signed" || d["tls_key"] != "ECDSA 256" || d["tls_sans"] != "device.example.org" || len(d["tls_sha256"]) != 64 {
		t.Fatalf("details = %v", d)
	}
	d = certDetails(testCert(t, "old.example.org", now.Add(-time.Minute)), now)
	if !strings.Contains(d["tls_flags"], "expired") {
		t.Fatalf("flags = %q, want expired", d["tls_flags"])
	}
}

func TestCertReuseAcrossAddresses(t *testing.T) {
	e := &Engine{svcReg: map[svcRegKey]*Service{}}
	mk := func(ip string) *Service {
		s := &Service{IP: ip, Obs: []Observation{{Source: "banner", Key: "tls_sha256", Value: "abc"}}}
		e.svcReg[svcRegKey{ip: ip, port: 443}] = s
		return s
	}
	a, b, c := mk("192.0.2.1"), mk("192.0.2.2"), mk("192.0.2.3")
	c.Obs[0].Value = "other"
	e.markCertReuse(b)
	if got := obsValue(a.Obs, "banner", "tls_shared_with"); got != "192.0.2.2" {
		t.Fatalf("a shared_with = %q", got)
	}
	if got := obsValue(b.Obs, "banner", "tls_shared_with"); got != "192.0.2.1" {
		t.Fatalf("b shared_with = %q", got)
	}
	if obsValue(c.Obs, "banner", "tls_shared_with") != "" {
		t.Fatal("unrelated certificate marked shared")
	}
}
