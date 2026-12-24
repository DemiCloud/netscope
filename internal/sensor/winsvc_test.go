package sensor

import (
	"reflect"
	"testing"
)

func TestServiceArgs(t *testing.T) {
	got := ServiceArgs("c.toml", "s.sock")
	want := []string{"sensor", "serve", "--socket", "s.sock", "--config", "c.toml"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}
	if got := ServiceArgs("", "s.sock"); len(got) != 4 {
		t.Fatalf("no config: got %v", got)
	}
}

func TestServiceArgsDatabase(t *testing.T) {
	got := ServiceArgs("", "s.sock", "--database")
	if got[len(got)-1] != "--database" {
		t.Fatalf("got %v", got)
	}
}

func TestDatabaseDefaultsOff(t *testing.T) {
	var c Config
	if c.historyDir() != "" {
		t.Fatal("database must default to off")
	}
	c.Database = true
	c.StateDir = "/x"
	if got := c.historyDir(); got != "/x/db" && got != "\\x\\db" {
		t.Fatalf("got %q", got)
	}
	c.DatabaseDir = "/y"
	if c.historyDir() != "/y" {
		t.Fatal("database_dir ignored")
	}
	c.RetentionDays = 7
	if c.retention().Hours() != 168 {
		t.Fatalf("retention %v", c.retention())
	}
}

func TestResolveConfigPath(t *testing.T) {
	t.Setenv("NETSCOPE_CONFIG", "")
	if got := ResolveConfigPath("a.toml"); got != "a.toml" {
		t.Fatalf("explicit path lost: %q", got)
	}
	t.Setenv("NETSCOPE_CONFIG", "env.toml")
	if got := ResolveConfigPath(""); got != "env.toml" {
		t.Fatalf("env ignored: %q", got)
	}
	if got := ResolveConfigPath("a.toml"); got != "a.toml" {
		t.Fatal("flag must beat env")
	}
	t.Setenv("NETSCOPE_CONFIG", "")
	if p := SystemConfigPath(); p == "" || ResolveConfigPath("") != "" && ResolveConfigPath("") != p {
		t.Fatalf("system path %q", p)
	}
}
