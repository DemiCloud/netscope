package update

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestManagedBy(t *testing.T) {
	for _, c := range []struct{ path, want string }{
		{"/usr/bin/netscope", "the system package manager"},
		{"/opt/homebrew/Cellar/netscope/1.0/bin/netscope", "Homebrew"},
		{"/usr/local/Cellar/netscope/1.0/bin/netscope", "Homebrew"},
		{"/nix/store/abc-netscope/bin/netscope", "nix"},
		{`C:\Users\alice\scoop\apps\netscope\current\netscope.exe`, "Scoop"},
		{`C:\ProgramData\chocolatey\bin\netscope.exe`, "Chocolatey"},
		{"/usr/local/bin/netscope", ""},
		{"/home/alice/bin/netscope", ""},
		{`C:\tools\netscope\netscope.exe`, ""},
	} {
		if got := ManagedBy(c.path); got != c.want {
			t.Errorf("ManagedBy(%q) = %q, want %q", c.path, got, c.want)
		}
	}
}

func TestTrustedKey(t *testing.T) {
	defer func(old string) { TrustedKeyHex = old }(TrustedKeyHex)
	TrustedKeyHex = ""
	if TrustedKey() != nil {
		t.Error("empty key accepted")
	}
	TrustedKeyHex = "zz"
	if TrustedKey() != nil {
		t.Error("malformed key accepted")
	}
	TrustedKeyHex = hex.EncodeToString(make([]byte, ed25519.PublicKeySize))
	if len(TrustedKey()) != ed25519.PublicKeySize {
		t.Error("valid key rejected")
	}
}

func TestRedirectToPlainHTTPRefused(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://192.0.2.1/asset", http.StatusFound)
	}))
	defer srv.Close()
	c := &Client{}
	if _, err := c.get(context.Background(), srv.URL, 1<<10); err == nil {
		t.Error("redirect to a non-local http URL was followed")
	}
}
