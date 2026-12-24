package config

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestBuiltinProfilesValid(t *testing.T) {
	list := BuiltinProfiles()
	if len(list) != 5 {
		t.Fatalf("got %d builtins", len(list))
	}
	if err := ValidateProfiles(list); err != nil {
		t.Fatal(err)
	}
	if !list[0].PassiveOnly || !list[3].UseProxy {
		t.Fatalf("flags: %+v %+v", list[0], list[3])
	}
}

func TestEffectiveProfilesAndFind(t *testing.T) {
	var c Config
	if got := c.EffectiveProfiles(); len(got) != 5 {
		t.Fatalf("defaults not offered: %d", len(got))
	}
	if _, ok := c.FindProfile("fast SWEEP"); !ok {
		t.Fatal("case-insensitive find failed")
	}
	c.Profiles = []Profile{{Name: "Mine", Timeout: "1s", Concurrency: 1, ThrottlePreset: "polite"}}
	if got := c.EffectiveProfiles(); len(got) != 1 {
		t.Fatalf("custom list ignored: %d", len(got))
	}
	if _, ok := c.FindProfile("Fast sweep"); ok {
		t.Fatal("builtin offered despite custom list")
	}
}

func TestProfileValidate(t *testing.T) {
	ok := BuiltinProfiles()[1]
	bad := []func(*Profile){
		func(p *Profile) { p.Name = " " },
		func(p *Profile) { p.Timeout = "soon" },
		func(p *Profile) { p.Concurrency = 0 },
		func(p *Profile) { p.Ports = []int{70000} },
		func(p *Profile) { p.BroadcastListen = "x" },
		func(p *Profile) { p.ThrottlePreset = "wild" },
	}
	for i, f := range bad {
		p := ok
		f(&p)
		if p.Validate() == nil {
			t.Errorf("case %d accepted", i)
		}
	}
	if err := ValidateProfiles([]Profile{ok, ok}); err == nil {
		t.Error("duplicate names accepted")
	}
}

func TestApplyProfile(t *testing.T) {
	c := Default()
	c.Scan.DefaultTarget = "192.0.2.0/24"
	c.Scan.SOCKSProxy = "198.51.100.1:1080"
	p, _ := c.FindProfile("Production-safe")
	got := c.ApplyProfile(p)
	if got.Scan.Concurrency != 16 || got.Scan.NetBIOS || got.Scan.DefaultTarget != "192.0.2.0/24" || got.Scan.SOCKSProxy != c.Scan.SOCKSProxy {
		t.Fatalf("%+v", got.Scan)
	}
	if c.Scan.Concurrency != 256 {
		t.Fatal("original mutated")
	}
}

func TestProfileFormRoundTrip(t *testing.T) {
	for _, p := range BuiltinProfiles() {
		got, err := NewProfileForm(p).Parse()
		if err != nil || !reflect.DeepEqual(got, p) {
			t.Errorf("%s: %v %+v", p.Name, err, got)
		}
	}
	f := NewProfileForm(BuiltinProfiles()[0])
	f.Concurrency = "many"
	if _, err := f.Parse(); err == nil {
		t.Error("bad concurrency accepted")
	}
}

func TestProfilesSaveLoadRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	c := Default()
	c.Profiles = BuiltinProfiles()
	if err := SaveTo(c, path); err != nil {
		t.Fatal(err)
	}
	got, err := loadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.Profiles, c.Profiles) {
		t.Fatalf("got %+v", got.Profiles)
	}
}

func TestLoadWithoutConfigWritesNothing(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("HOME", dir)
	c, _, err := Load()
	if err != nil || len(c.Profiles) != 0 {
		t.Fatalf("%v %+v", err, c.Profiles)
	}
	n := 0
	_ = filepath.Walk(dir, func(string, os.FileInfo, error) error { n++; return nil })
	if n != 1 {
		t.Fatalf("Load wrote %d entries", n-1)
	}
}
