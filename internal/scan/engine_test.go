package scan

import (
	"encoding/json"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"
)

// startEngineService runs eng.RunSession over net.Pipe and returns the client
// side, like startTestService but for an explicitly configured Engine.
func startEngineService(t *testing.T, eng *Engine) *testService {
	t.Helper()
	client, server := net.Pipe()
	ts := &testService{
		t: t, conn: client,
		enc:  json.NewEncoder(client),
		dec:  json.NewDecoder(client),
		done: make(chan error, 1),
	}
	go func() { ts.done <- eng.RunSession(server) }()
	t.Cleanup(func() {
		client.Close()
		select {
		case <-ts.done:
		case <-time.After(svcTestTimeout):
			t.Error("RunSession did not return after client close")
		}
	})
	return ts
}

func TestEngineReadyHandshakeFields(t *testing.T) {
	eng := NewEngine(EngineOptions{AppVersion: "v1.2.3", SensorID: "sensor-a", HostChangesAllowed: true})
	ts := startEngineService(t, eng)
	m := ts.recv()
	if !m.Ready {
		t.Fatalf("first message not Ready: %+v", m)
	}
	if m.ProtoVersion != ProtocolVersion {
		t.Errorf("ProtoVersion = %d, want %d", m.ProtoVersion, ProtocolVersion)
	}
	if m.AppVersion != "v1.2.3" || m.SensorID != "sensor-a" {
		t.Errorf("AppVersion/SensorID = %q/%q", m.AppVersion, m.SensorID)
	}
	if m.OS != runtime.GOOS || m.Arch != runtime.GOARCH {
		t.Errorf("OS/Arch = %q/%q", m.OS, m.Arch)
	}
	if m.Hostname == "" {
		t.Error("Hostname empty")
	}
	if len(m.Capabilities) == 0 {
		t.Error("Capabilities empty")
	}
	if !m.HostChangesAllowed {
		t.Error("HostChangesAllowed = false, want true")
	}
}

func TestEngineRandomSensorID(t *testing.T) {
	a := NewEngine(EngineOptions{}).opts.SensorID
	b := NewEngine(EngineOptions{}).opts.SensorID
	if a == "" || a == b {
		t.Errorf("sensor IDs not unique/non-empty: %q %q", a, b)
	}
}

func TestPolicyDeniedByDefaultInDaemon(t *testing.T) {
	ts := startEngineService(t, NewEngine(EngineOptions{Daemon: true}))
	ts.handshake()
	for cmd := range hostChangeCmds {
		ts.send(ServiceCmd{Cmd: cmd, Target: "192.0.2.1"})
		m := ts.recvUntil(func(m ServiceMsg) bool { return m.Err != "" })
		if !strings.Contains(m.Err, "denied") {
			t.Errorf("%s: Err = %q, want denied", cmd, m.Err)
		}
		if m.CacheOp == nil || m.CacheOp.OK || m.CacheOp.Op != cmd {
			t.Errorf("%s: CacheOp = %+v, want failed op", cmd, m.CacheOp)
		}
	}
	// A read-only command still works.
	ts.send(ServiceCmd{Cmd: "if-snapshot"})
	ts.recvUntil(func(m ServiceMsg) bool { return m.IfSnapDone })
}

func TestPolicyAllowedWhenEnabled(t *testing.T) {
	// hosts-add with no params is a no-op after the policy check, so this
	// proves dispatch reached the handler without touching the host.
	eng := NewEngine(EngineOptions{Daemon: true, HostChangesAllowed: true})
	if got := eng.authorize("hosts-add"); got != "" {
		t.Errorf("authorize(hosts-add) = %q, want allowed", got)
	}
	if got := NewEngine(EngineOptions{Daemon: true}).authorize("hosts-add"); got == "" {
		t.Error("authorize(hosts-add) allowed on default daemon engine")
	}
	for cmd := range hostChangeCmds {
		if got := eng.authorize(cmd); got != "" {
			t.Errorf("authorize(%s) = %q with host changes enabled", cmd, got)
		}
	}
	ts := startEngineService(t, eng)
	ts.handshake()
	ts.send(ServiceCmd{Cmd: "hosts-add"}) // missing params: silently ignored
	ts.send(ServiceCmd{Cmd: "bogus"})
	m := ts.recvUntil(func(m ServiceMsg) bool { return m.Err != "" })
	if m.Err != "unknown command: bogus" {
		t.Errorf("Err = %q (hosts-add must not be denied)", m.Err)
	}
}

func TestPolicyUnknownCommandDenied(t *testing.T) {
	for _, hc := range []bool{false, true} {
		got := NewEngine(EngineOptions{HostChangesAllowed: hc}).authorize("format-disk")
		if got != "unknown command: format-disk" {
			t.Errorf("hostChanges=%v: authorize = %q", hc, got)
		}
	}
}

func TestOversizedMessageClosesSession(t *testing.T) {
	ts := startEngineService(t, NewEngine(EngineOptions{}))
	ts.handshake()
	big := `{"cmd":"scan","target":"` + strings.Repeat("a", MaxMessageSize) + `"}` + "\n"
	go func() {
		ts.conn.SetWriteDeadline(time.Now().Add(svcTestTimeout))
		_, _ = ts.conn.Write([]byte(big)) // fails once the server closes; fine
	}()
	if err := ts.waitDone(); err == nil {
		t.Error("RunSession returned nil for oversized message")
	}
}

func TestMaxSizeMessageAccepted(t *testing.T) {
	ts := startEngineService(t, NewEngine(EngineOptions{}))
	ts.handshake()
	// Just under the cap: must be parsed normally (unknown command -> Err).
	pad := strings.Repeat("a", MaxMessageSize-100)
	ts.send(ServiceCmd{Cmd: "bogus", Target: pad})
	ts.recvUntil(func(m ServiceMsg) bool { return m.Err == "unknown command: bogus" })
}

func TestOUIDirIgnoresClientPathInDaemon(t *testing.T) {
	server := t.TempDir()
	d := NewEngine(EngineOptions{Daemon: true, DataDir: server})
	if got := d.ouiDir("/etc/evil"); got != server {
		t.Errorf("daemon ouiDir = %q, want %q", got, server)
	}
	if got := d.ouiDir(""); got != server {
		t.Errorf("daemon ouiDir(empty) = %q, want %q", got, server)
	}
	// Daemon with no configured dir still never returns the client path.
	if got := NewEngine(EngineOptions{Daemon: true}).ouiDir("/etc/evil"); got == "/etc/evil" || got == "" {
		t.Errorf("daemon default ouiDir = %q", got)
	}
	// Local child keeps honouring the client's directory.
	l := NewEngine(EngineOptions{HostChangesAllowed: true})
	if got := l.ouiDir("/data"); got != "/data" {
		t.Errorf("local ouiDir = %q, want /data", got)
	}
}

func TestSlowClientDropped(t *testing.T) {
	old := writeTimeout
	writeTimeout = 200 * time.Millisecond
	defer func() { writeTimeout = old }()

	client, server := net.Pipe()
	defer client.Close()
	done := make(chan error, 1)
	go func() { done <- NewEngine(EngineOptions{}).RunSession(server) }()
	// The client never reads: the writer blocks on the pipe, the queue
	// fills, and the session must end instead of blocking forever.
	enc := json.NewEncoder(client)
	go func() {
		for i := 0; i < 3*sendQueueLen; i++ {
			client.SetWriteDeadline(time.Now().Add(svcTestTimeout))
			if enc.Encode(ServiceCmd{Cmd: "bogus"}) != nil {
				return
			}
		}
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Error("RunSession returned nil for a dropped slow client")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("slow client was not dropped")
	}
}
