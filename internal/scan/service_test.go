package scan

import (
	"encoding/json"
	"net"
	"testing"
	"time"
)

// Commands handled by RunServiceConn (service.go):
//
//	scan, stop, port-scan, port-scan-stop, probe,
//	dhcp-start, dhcp-stop, bcast-start, bcast-stop, arp-start, arp-stop,
//	arp-snapshot, arp-delete, arp-clear, arp-ping,
//	dns-snapshot, dns-delete, dns-clear,
//	route-snapshot, route-delete, socket-snapshot, hosts-snapshot,
//	if-snapshot, eventlog-snapshot, wake, hosts-add, hosts-delete,
//	netbios, proxy-test, oui-update, resolve, shutdown
//	(anything else -> ServiceMsg{Err: "unknown command: ..."}; there is no ping).
//
// Deliberately NOT tested here because they mutate the host or need a real
// network: arp-delete, arp-clear, dns-delete, dns-clear, route-delete,
// hosts-add, hosts-delete, oui-update, wake, arp-ping, scan/port-scan/probe,
// netbios, proxy-test, resolve, dhcp-*, bcast-*.

const svcTestTimeout = 5 * time.Second

// testService is a client handle to an in-process RunServiceConn.
type testService struct {
	t    *testing.T
	conn net.Conn
	enc  *json.Encoder
	dec  *json.Decoder
	done chan error // receives RunServiceConn's return value
}

// startTestService runs RunServiceConn over net.Pipe and returns the client
// side. The Ready message is NOT consumed. Cleanup closes the pipe and
// waits for RunServiceConn to return.
func startTestService(t *testing.T) *testService {
	t.Helper()
	client, server := net.Pipe()
	ts := &testService{
		t: t, conn: client,
		enc:  json.NewEncoder(client),
		dec:  json.NewDecoder(client),
		done: make(chan error, 1),
	}
	go func() { ts.done <- RunServiceConn(server) }()
	t.Cleanup(func() {
		client.Close()
		select {
		case <-ts.done:
		case <-time.After(svcTestTimeout):
			t.Error("RunServiceConn did not return after client close")
		}
	})
	return ts
}

// send writes one command, failing the test on error or timeout.
func (ts *testService) send(cmd ServiceCmd) {
	ts.t.Helper()
	ts.conn.SetWriteDeadline(time.Now().Add(svcTestTimeout))
	if err := ts.enc.Encode(cmd); err != nil {
		ts.t.Fatalf("send %q: %v", cmd.Cmd, err)
	}
}

// recv reads one message, failing the test on error or timeout.
func (ts *testService) recv() ServiceMsg {
	ts.t.Helper()
	ts.conn.SetReadDeadline(time.Now().Add(svcTestTimeout))
	var m ServiceMsg
	if err := ts.dec.Decode(&m); err != nil {
		ts.t.Fatalf("recv: %v", err)
	}
	return m
}

// recvUntil reads messages until pred is true and returns that message.
func (ts *testService) recvUntil(pred func(ServiceMsg) bool) ServiceMsg {
	ts.t.Helper()
	for {
		if m := ts.recv(); pred(m) {
			return m
		}
	}
}

// handshake consumes Ready and the PTR Resolver WorkerStatus.
func (ts *testService) handshake() {
	ts.t.Helper()
	if m := ts.recv(); !m.Ready {
		ts.t.Fatalf("first message not Ready: %+v", m)
	}
	m := ts.recv()
	if m.WorkerStatus == nil || m.WorkerStatus.Name != "PTR Resolver" || !m.WorkerStatus.Running {
		ts.t.Fatalf("expected PTR Resolver running, got %+v", m)
	}
}

// waitDone waits for RunServiceConn to return and yields its error.
func (ts *testService) waitDone() error {
	ts.t.Helper()
	select {
	case err := <-ts.done:
		ts.done <- err // keep cleanup happy
		return err
	case <-time.After(svcTestTimeout):
		ts.t.Fatal("RunServiceConn did not return")
		return nil
	}
}

func TestServiceReadyAndWorkerStatus(t *testing.T) {
	ts := startTestService(t)
	ts.handshake()
}

func TestServiceUnknownCommand(t *testing.T) {
	ts := startTestService(t)
	ts.handshake()
	ts.send(ServiceCmd{Cmd: "ping"})
	m := ts.recvUntil(func(m ServiceMsg) bool { return m.Err != "" })
	if m.Err != "unknown command: ping" {
		t.Errorf("Err = %q", m.Err)
	}
	// Connection must still be usable afterwards.
	ts.send(ServiceCmd{Cmd: "nope"})
	ts.recvUntil(func(m ServiceMsg) bool { return m.Err == "unknown command: nope" })
}

func TestServiceScanMissingTarget(t *testing.T) {
	ts := startTestService(t)
	ts.handshake()
	ts.send(ServiceCmd{Cmd: "scan"})
	m := ts.recvUntil(func(m ServiceMsg) bool { return m.Err != "" })
	if m.Err != "scan: missing target or config" {
		t.Errorf("Err = %q", m.Err)
	}
}

func TestServiceStopIdle(t *testing.T) {
	ts := startTestService(t)
	ts.handshake()
	ts.send(ServiceCmd{Cmd: "stop"})
	// Prove the loop is still alive and in order.
	ts.send(ServiceCmd{Cmd: "bogus"})
	ts.recvUntil(func(m ServiceMsg) bool { return m.Err != "" })
}

func TestServiceArpStartStop(t *testing.T) {
	ts := startTestService(t)
	ts.handshake()
	ts.send(ServiceCmd{Cmd: "arp-start"})
	m := ts.recvUntil(func(m ServiceMsg) bool { return m.WorkerStatus != nil })
	if m.WorkerStatus.Name != "ARP Poll" || !m.WorkerStatus.Running {
		t.Fatalf("got %+v", m.WorkerStatus)
	}
	ts.send(ServiceCmd{Cmd: "arp-stop"})
	m = ts.recvUntil(func(m ServiceMsg) bool { return m.WorkerStatus != nil })
	if m.WorkerStatus.Name != "ARP Poll" || m.WorkerStatus.Running {
		t.Fatalf("got %+v", m.WorkerStatus)
	}
}

// Read-only snapshot commands: each streams zero or more entries then a
// done marker. Contents depend on the host, so only the terminator is checked.
func TestServiceSnapshots(t *testing.T) {
	cases := []struct {
		cmd  string
		done func(ServiceMsg) bool
	}{
		{"if-snapshot", func(m ServiceMsg) bool { return m.IfSnapDone }},
		{"arp-snapshot", func(m ServiceMsg) bool { return m.ARPSnapDone }},
		{"route-snapshot", func(m ServiceMsg) bool { return m.RouteSnapDone }},
		{"socket-snapshot", func(m ServiceMsg) bool { return m.SocketSnapDone }},
		{"hosts-snapshot", func(m ServiceMsg) bool { return m.HostsSnapDone }},
		{"dns-snapshot", func(m ServiceMsg) bool { return m.DNSSnapDone }},
	}
	for _, c := range cases {
		t.Run(c.cmd, func(t *testing.T) {
			ts := startTestService(t)
			ts.handshake()
			ts.send(ServiceCmd{Cmd: c.cmd})
			ts.recvUntil(c.done)
		})
	}
}

func TestServiceIfSnapshotEntries(t *testing.T) {
	ts := startTestService(t)
	ts.handshake()
	ts.send(ServiceCmd{Cmd: "if-snapshot"})
	n := 0
	ts.recvUntil(func(m ServiceMsg) bool {
		if m.IfEntry != nil {
			n++
		}
		return m.IfSnapDone
	})
	if n == 0 {
		t.Skip("host reports no interfaces")
	}
}

func TestServiceShutdown(t *testing.T) {
	ts := startTestService(t)
	ts.handshake()
	ts.send(ServiceCmd{Cmd: "shutdown"})
	if err := ts.waitDone(); err != nil {
		t.Errorf("RunServiceConn = %v, want nil", err)
	}
}

func TestServiceClientCloseEndsCleanly(t *testing.T) {
	ts := startTestService(t)
	ts.handshake()
	ts.conn.Close()
	if err := ts.waitDone(); err != nil {
		t.Errorf("RunServiceConn = %v, want nil", err)
	}
}

func TestServiceMalformedJSONEndsCleanly(t *testing.T) {
	ts := startTestService(t)
	ts.handshake()
	ts.conn.SetWriteDeadline(time.Now().Add(svcTestTimeout))
	if _, err := ts.conn.Write([]byte("{not json\n")); err != nil {
		t.Fatal(err)
	}
	if err := ts.waitDone(); err != nil {
		t.Errorf("RunServiceConn = %v, want nil", err)
	}
}
