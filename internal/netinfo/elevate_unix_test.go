//go:build !windows

package netinfo

import "testing"

func TestAppleScriptAdmin(t *testing.T) {
	got := appleScriptAdmin("/opt/net scope/net-scope", []string{"service", "it's"})
	want := `do shell script "'/opt/net scope/net-scope' 'service' 'it'\\''s'" with administrator privileges`
	if got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

func TestElevationHint(t *testing.T) {
	if ElevationHint("/usr/bin/net-scope") == "" {
		t.Error("empty hint")
	}
}
