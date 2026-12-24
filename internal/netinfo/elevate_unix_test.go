//go:build !windows

package netinfo

import (
	"path/filepath"
	"testing"
)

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

func TestElevateCommandAvoidsPkexecInTUI(t *testing.T) {
	t.Setenv("DISPLAY", ":0")
	t.Setenv("DEMIGLASS_BACKEND", "tui")
	cmd, err := ElevateCommand("/bin/true", nil)
	if err != nil {
		t.Skip(err) // root, or no helper: nothing to check
	}
	if filepath.Base(cmd.Path) == "pkexec" {
		t.Fatalf("pkexec chosen under the terminal UI: %v", cmd.Args)
	}
}
