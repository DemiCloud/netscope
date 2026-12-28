package sensor

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestWithDefaultPort(t *testing.T) {
	for in, want := range map[string]string{
		"":                   "",
		" 192.0.2.10 ":       "192.0.2.10:7443",
		"192.0.2.10:9000":    "192.0.2.10:9000",
		"sensor.example.com": "sensor.example.com:7443",
		"2001:db8::1":        "[2001:db8::1]:7443",
		"[2001:db8::1]":      "[2001:db8::1]:7443",
		"[2001:db8::1]:9000": "[2001:db8::1]:9000",
	} {
		if got := WithDefaultPort(in); got != want {
			t.Errorf("WithDefaultPort(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDialable(t *testing.T) {
	ipn := func(s string) net.Addr { return &net.IPNet{IP: net.ParseIP(s)} }
	local := []net.Addr{ipn("127.0.0.1"), ipn("fe80::1"), ipn("2001:db8::1"), ipn("192.0.2.10")}
	got := dialable(&net.TCPAddr{IP: net.IPv6unspecified, Port: 7443}, local)
	if want := []string{"192.0.2.10:7443", "[2001:db8::1]:7443"}; !slices.Equal(got, want) {
		t.Errorf("wildcard: %v, want %v", got, want)
	}
	got = dialable(&net.TCPAddr{IP: net.ParseIP("192.0.2.20"), Port: 9000}, local)
	if want := []string{"192.0.2.20:9000"}; !slices.Equal(got, want) {
		t.Errorf("fixed: %v, want %v", got, want)
	}
}

func TestNormalizePinQuoted(t *testing.T) {
	for _, in := range []string{`"ABAB cdcd"`, "'abab cdcd'", "`abab:cdcd`"} {
		if got := NormalizePin(in); got != "ababcdcd" {
			t.Errorf("NormalizePin(%q) = %q", in, got)
		}
	}
}

func TestAnnounce(t *testing.T) {
	var lines []string
	logf := func(f string, a ...any) { lines = append(lines, fmt.Sprintf(f, a...)) }
	pin := strings.Repeat("ab", 16)
	st := &Store{Dir: t.TempDir(), Authorized: []Client{{Name: "alice", Pin: strings.Repeat("cd", 16)}}}
	announce(logf, pin, "", &net.TCPAddr{IP: net.ParseIP("192.0.2.10"), Port: 7443}, st)
	all := strings.Join(lines, "\n")
	for _, want := range []string{`"` + FormatPin(pin) + `"`, "listening on 192.0.2.10:7443", `trusts "alice" ("` + FormatPin(st.Authorized[0].Pin) + `")`} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q in:\n%s", want, all)
		}
	}

	lines = nil
	cfg := filepath.Join(t.TempDir(), "sensor.toml")
	announce(logf, pin, cfg, nil, st)
	if all = strings.Join(lines, "\n"); !strings.Contains(all, "not listening") || !strings.Contains(all, cfg) {
		t.Errorf("no-listener hint: %s", all)
	}
}

func TestLoadConfigDefaultListen(t *testing.T) {
	load := func(body string) Config {
		p := filepath.Join(t.TempDir(), "c.toml")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		c, err := LoadConfig(p)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	client := "[[authorized_clients]]\nfingerprint = \"" + strings.Repeat("ab", 16) + "\"\n"
	if got := load("").Listen; got != "" {
		t.Errorf("no clients: listen %q, want none", got)
	}
	if got := load(client).Listen; got != ":7443" {
		t.Errorf("trusted client: listen %q", got)
	}
	if got := load("listen = \"192.0.2.10:9000\"\n" + client).Listen; got != "192.0.2.10:9000" {
		t.Errorf("explicit: listen %q", got)
	}
}
