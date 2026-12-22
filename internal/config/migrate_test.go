package config

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/DemiCloud/DemiBase"
)

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func TestMigrate_MovesStateAndOUI_CopiesConfig(t *testing.T) {
	root := t.TempDir()
	old := filepath.Join(root, "old")
	d := demibase.Dirs{
		Config: filepath.Join(root, "cfg"),
		State:  filepath.Join(root, "state"),
		Data:   filepath.Join(root, "data"),
	}
	write(t, filepath.Join(old, "config.toml"), "default_mode = \"cli\"\n")
	write(t, filepath.Join(old, "state.json"), "{\"version\":1}")
	write(t, filepath.Join(old, "oui.json"), "[]")

	got := migrate(old, d)
	if len(got) != 3 {
		t.Fatalf("actions = %v, want 3", got)
	}
	for _, p := range []string{
		filepath.Join(d.Config, "config.toml"),
		filepath.Join(d.State, "state.json"),
		filepath.Join(d.Data, "oui.json"),
	} {
		if !exists(p) {
			t.Errorf("%s missing after migrate", p)
		}
	}
	if !exists(filepath.Join(old, "config.toml")) {
		t.Error("config.toml should be copied, not moved")
	}
	if exists(filepath.Join(old, "state.json")) || exists(filepath.Join(old, "oui.json")) {
		t.Error("state.json and oui.json should be moved")
	}

	if again := migrate(old, d); len(again) != 0 {
		t.Errorf("second run did something: %v", again)
	}
}

func TestMigrate_NeverOverwrites(t *testing.T) {
	root := t.TempDir()
	old := filepath.Join(root, "old")
	d := demibase.Dirs{State: filepath.Join(root, "state")}
	write(t, filepath.Join(old, "state.json"), "old")
	write(t, filepath.Join(d.State, "state.json"), "new")

	if got := migrate(old, d); len(got) != 0 {
		t.Fatalf("actions = %v, want none", got)
	}
	b, _ := os.ReadFile(filepath.Join(d.State, "state.json"))
	if string(b) != "new" {
		t.Errorf("destination overwritten: %q", b)
	}
}

func TestMigrate_PortableSkipped(t *testing.T) {
	root := t.TempDir()
	old := filepath.Join(root, "old")
	write(t, filepath.Join(old, "state.json"), "{}")
	d := demibase.Dirs{State: filepath.Join(root, "state"), Portable: true}
	if got := migrate(old, d); len(got) != 0 {
		t.Errorf("portable mode migrated: %v", got)
	}
}

func resetDirs() { dirsOnce = sync.Once{} }

func TestLoad_NoConfig_ReturnsDefaultsWritesNothing(t *testing.T) {
	root := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(root, "c"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(root, "s"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(root, "d"))
	resetDirs()
	t.Cleanup(resetDirs)

	cfg, path, err := Load()
	if err != nil || path != "" {
		t.Fatalf("Load = %v, %q, %v; want defaults, empty path, nil", cfg.Scan.Timeout, path, err)
	}
	if cfg.Scan.Timeout != "1s" {
		t.Errorf("Timeout = %q, want default", cfg.Scan.Timeout)
	}
	if ents, _ := os.ReadDir(root); len(ents) != 0 {
		t.Errorf("Load wrote to disk: %v", ents)
	}
	if !strings.HasPrefix(DataDir(), filepath.Join(root, "d")) || !strings.HasPrefix(StateDir(), filepath.Join(root, "s")) {
		t.Errorf("dirs not under XDG: data=%q state=%q", DataDir(), StateDir())
	}
}

func TestLoad_ReadsConfigFromConfigDir(t *testing.T) {
	root := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", root)
	resetDirs()
	t.Cleanup(resetDirs)
	write(t, filepath.Join(root, AppID, File), "[scan]\ntimeout = \"7s\"\n")

	cfg, path, err := Load()
	if err != nil || path == "" {
		t.Fatalf("Load: path=%q err=%v", path, err)
	}
	if cfg.Scan.Timeout != "7s" || cfg.Scan.Concurrency != 256 {
		t.Errorf("got timeout %q concurrency %d; want file value merged over defaults", cfg.Scan.Timeout, cfg.Scan.Concurrency)
	}
}
