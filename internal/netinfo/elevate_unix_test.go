//go:build !windows

package netinfo

import "testing"

func TestAppleScriptAdmin(t *testing.T) {
	got := appleScriptAdmin("/opt/net scope/netscope", []string{"service", "it's"})
	want := `do shell script "'/opt/net scope/netscope' 'service' 'it'\\''s'" with administrator privileges`
	if got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

func TestElevationHint(t *testing.T) {
	if ElevationHint("/usr/bin/netscope") == "" {
		t.Error("empty hint")
	}
}
