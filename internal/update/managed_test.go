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

func TestTrustedKeys(t *testing.T) {
	defer func(old string) { TrustedKeyHex = old }(TrustedKeyHex)
	one := hex.EncodeToString(make([]byte, ed25519.PublicKeySize))
	for _, c := range []struct {
		in   string
		want int
	}{
		{"", 0},
		{"zz", 0},
		{one, 1},
		{one + "," + one, 2},
		{" " + one + " , " + one + ",", 2},
		{one + ",zz", 0}, // one bad entry fails closed
	} {
		TrustedKeyHex = c.in
		if got := len(TrustedKeys()); got != c.want {
			t.Errorf("TrustedKeys(%q) = %d keys, want %d", c.in, got, c.want)
		}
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
