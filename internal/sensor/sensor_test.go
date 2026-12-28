//go:build !windows

package sensor

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/demicloud/netscope/internal/scan"
)

func TestValidateHost(t *testing.T) {
	for _, bad := range []string{"", "-oProxyCommand=x", "a b", "host\n", "ho\x00st"} {
		if ValidateHost(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	for _, ok := range []string{"example.com", "alice@example.com", "ssh://bob@192.0.2.1:2222"} {
		if ValidateHost(ok) != nil {
			t.Errorf("%q rejected", ok)
		}
	}
}

func TestTargetArgs(t *testing.T) {
	a, err := Target{SSH: "ssh://bob@192.0.2.1:2222", RemoteSocket: "/var/run/x.sock"}.Args()
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(a, " ")
	for _, want := range []string{"BatchMode=yes", "-T", "-p 2222", "-- bob@192.0.2.1 netscope sensor attach --socket /var/run/x.sock"} {
		if !strings.Contains(got, want) {
			t.Errorf("args %q missing %q", got, want)
		}
	}
	for _, tg := range []Target{
		{SSH: "-oProxyCommand=evil"},
		{SSH: "h", RemoteCommand: "netscope; rm -rf /"},
		{SSH: "h", RemoteSocket: "/tmp/a b"},
		{SSH: "ssh://-bad@h"},
	} {
		if _, err := tg.Args(); err == nil {
			t.Errorf("%+v accepted", tg)
		}
	}
}

func TestDialCommandSkipsNoiseAndBridges(t *testing.T) {
	cmd := exec.Command("sh", "-c", "echo 'Welcome banner'; echo "+AttachMarker+"; cat")
	c, err := DialCommand(context.Background(), cmd)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write([]byte("hello\n")); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil || line != "hello\n" {
		t.Fatalf("got %q, %v", line, err)
	}
}

func TestDialCommandReportsStderr(t *testing.T) {
	cmd := exec.Command("sh", "-c", "echo 'Permission denied (publickey).' >&2; exit 255")
	_, err := DialCommand(context.Background(), cmd)
	if err == nil || !strings.Contains(err.Error(), "Permission denied") {
		t.Fatalf("want stderr in error, got %v", err)
	}
}

func TestLoadConfigListen(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.toml")
	for _, bad := range []string{"9", ":0", "192.0.2.1", "192.0.2.1:"} {
		if err := os.WriteFile(p, []byte("listen = \""+bad+"\"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadConfig(p); err == nil {
			t.Fatalf("listen %q accepted", bad)
		}
	}
	if err := os.WriteFile(p, []byte("listen = \"192.0.2.1:4000\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if c, err := LoadConfig(p); err != nil || c.Listen != "192.0.2.1:4000" {
		t.Fatalf("explicit listen: %+v %v", c, err)
	}
	if err := os.WriteFile(p, []byte("allow_host_changes = true\npassive = false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := LoadConfig(p)
	if err != nil || !c.AllowHostChanges || c.passive() {
		t.Fatalf("bad config %+v %v", c, err)
	}
}

func TestLoadConfigAuthorizedFingerprint(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.toml")
	fp := "abababababababababababababababab"
	cfg := "[[authorized_clients]]\nname = \"alice\"\nfingerprint = \"" + fp + "\"\n"
	if err := os.WriteFile(p, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := LoadConfig(p)
	if err != nil || len(c.AuthorizedClients) != 1 || c.AuthorizedClients[0].Pin != fp {
		t.Fatalf("authorized client: %+v %v", c, err)
	}
}

func TestServeAttachEndToEnd(t *testing.T) {
	dir, err := os.MkdirTemp("", "ns") // short path: unix socket limit
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "d", "s.sock")
	off := false
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Serve(ctx, ServeOptions{Socket: sock, Config: Config{Passive: &off, StateDir: t.TempDir()}})
	}()
	t.Cleanup(func() { cancel(); <-done })
	// The socket appears at bind time and is chmodded just after, inside a
	// 0700 directory, so wait for the final mode before asserting on it.
	for i := 0; i < 100; i++ {
		if fi, err := os.Stat(sock); err == nil && fi.Mode().Perm() == 0o600 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	fi, err := os.Stat(sock)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("socket mode %v", fi.Mode().Perm())
	}
	if di, _ := os.Stat(filepath.Dir(sock)); di.Mode().Perm() != 0o700 {
		t.Errorf("dir mode %v", di.Mode().Perm())
	}

	// Bridge attach through a pipe pair.
	cr, sw := io.Pipe()
	sr, cw := io.Pipe()
	go func() { _ = Attach(sock, sr, sw); sw.Close() }()
	br := bufio.NewReader(cr)
	if l, _ := br.ReadString('\n'); strings.TrimSpace(l) != AttachMarker {
		t.Fatalf("no marker, got %q", l)
	}
	dec := json.NewDecoder(br)
	var m scan.ServiceMsg
	if err := dec.Decode(&m); err != nil || !m.Ready {
		t.Fatalf("ready: %+v %v", m, err)
	}
	cw.Close()
}

func TestRemoveStaleRefusesNonSocket(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if removeStale(p) == nil {
		t.Fatal("regular file treated as stale socket")
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatal("file was removed")
	}
}

func TestAuthorizedClients(t *testing.T) {
	pin := strings.Repeat("ab", 16)
	if !ValidPin(pin) {
		t.Skip("test pin format no longer valid")
	}
	c := Config{AuthorizedClients: []AuthorizedClient{{Name: "alice", Pin: pin}}, StateDir: t.TempDir()}
	st := c.NewStore()
	if !st.IsPaired(pin) {
		t.Fatal("authorized pin should be accepted without pairing")
	}
	if st.IsPaired(strings.Repeat("cd", 16)) {
		t.Fatal("unknown pin accepted")
	}
	if _, err := st.Revoke("alice"); err == nil || !strings.Contains(err.Error(), "config") {
		t.Fatalf("revoke of a config client should point at the config, got %v", err)
	}
}

func TestPinFormat(t *testing.T) {
	p := strings.Repeat("ab12", 8)
	g := FormatPin(p)
	if g != strings.TrimSpace(strings.Repeat("ab12 ", 8)) {
		t.Fatalf("FormatPin = %q", g)
	}
	if got := NormalizePin(strings.ToUpper(g)); got != p || !ValidPin(got) {
		t.Fatalf("NormalizePin = %q", got)
	}
	if ValidPin(strings.Repeat("ab", 32)) {
		t.Fatal("64-char pin should no longer be valid")
	}
}

func TestLockSocketExcludesSecondDaemon(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "s.sock")
	a, err := lockSocket(sock)
	if err != nil {
		t.Fatal(err)
	}
	if b, err := lockSocket(sock); err == nil {
		b.Close()
		t.Fatal("second lock succeeded while the first is held")
	}
	a.Close()
	c, err := lockSocket(sock)
	if err != nil {
		t.Fatalf("lock not released: %v", err)
	}
	c.Close()
}
