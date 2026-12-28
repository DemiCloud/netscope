package sensor

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func fakePortable(t *testing.T, dir string) {
	t.Helper()
	old := portableDir
	t.Cleanup(func() { portableDir = old })
	portableDir = func() string { return dir }
}

func TestPortablePaths(t *testing.T) {
	dir := t.TempDir()
	fakePortable(t, dir)
	t.Setenv("NETSCOPE_CONFIG", "")

	if got := ResolveConfigPath(""); got != "" {
		t.Errorf("without sensor.toml: ResolveConfigPath = %q, want defaults", got)
	}
	file := filepath.Join(dir, PortableConfigFile)
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := ResolveConfigPath(""); got != file {
		t.Errorf("ResolveConfigPath = %q, want %q", got, file)
	}
	if got := ResolveConfigPath("explicit.toml"); got != "explicit.toml" {
		t.Errorf("explicit path lost: %q", got)
	}
	want := filepath.Join(dir, "state", "sensor")
	if got := (Config{}).StateDirOrDefault(); got != want {
		t.Errorf("StateDirOrDefault = %q, want %q", got, want)
	}
}

func TestConfiguredStateDirHoldsData(t *testing.T) {
	c := Config{StateDir: t.TempDir()}
	if got := c.DataDirOrDefault(); got != c.StateDir {
		t.Errorf("DataDirOrDefault = %q, want %q", got, c.StateDir)
	}
}

func TestClientSocket(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a non-root unix user")
	}
	dir := t.TempDir()
	old := systemSocket
	t.Cleanup(func() { systemSocket = old })
	systemSocket = filepath.Join(dir, "system.sock")
	t.Setenv("RUNTIME_DIRECTORY", "")
	t.Setenv("XDG_RUNTIME_DIR", dir)
	own := filepath.Join(dir, "netscope", "sensor.sock")

	if got := clientSocket(); got != own {
		t.Errorf("no sockets: %q, want %q", got, own)
	}
	if err := os.WriteFile(systemSocket, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := clientSocket(); got != systemSocket {
		t.Errorf("system only: %q, want %q", got, systemSocket)
	}
	if err := os.MkdirAll(filepath.Dir(own), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(own, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := clientSocket(); got != own {
		t.Errorf("both: %q, want %q", got, own)
	}

	t.Setenv("RUNTIME_DIRECTORY", "/run/netscope:/run/other")
	if got, want := DefaultSocket(), "/run/netscope/sensor.sock"; got != want {
		t.Errorf("DefaultSocket = %q, want %q", got, want)
	}
}
