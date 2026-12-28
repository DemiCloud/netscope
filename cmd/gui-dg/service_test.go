package guidg

import (
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/demicloud/netscope/internal/scan"
)

// pipeTransport serves an in-process engine session over net.Pipe.
type pipeTransport struct{ opts scan.EngineOptions }

func (p pipeTransport) Open(bool) (func() (net.Conn, error), error) {
	c, srv := net.Pipe()
	go scan.NewEngine(p.opts).RunSession(srv)
	return func() (net.Conn, error) { return c, nil }, nil
}

func startPipe(t *testing.T, opts scan.EngineOptions) (*Service, chan scan.ServiceMsg) {
	t.Helper()
	msgs := make(chan scan.ServiceMsg, 256)
	s := &Service{Label: "Test", Transport: pipeTransport{opts}}
	s.OnMsg = func(m scan.ServiceMsg) { msgs <- m }
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Shutdown)
	select {
	case m := <-msgs:
		if !m.Ready {
			t.Fatalf("first message not Ready: %+v", m)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no Ready")
	}
	return s, msgs
}

func TestServiceReadyInfo(t *testing.T) {
	s, _ := startPipe(t, scan.EngineOptions{HostChangesAllowed: true})
	if !s.Running() || !s.HostChangesAllowed() {
		t.Error("expected running with host changes allowed")
	}
	if len(s.Info().Capabilities) == 0 {
		t.Fatal("no capabilities advertised")
	}
	if !s.Has(s.Info().Capabilities[0]) || s.Has("no-such-capability") {
		t.Errorf("capability gating wrong: %v", s.Info().Capabilities)
	}
	if s.Info().ProtoVersion != scan.ProtocolVersion {
		t.Error("protocol version not recorded")
	}
}

func TestServiceHostChangesDenied(t *testing.T) {
	s, _ := startPipe(t, scan.EngineOptions{})
	if s.HostChangesAllowed() {
		t.Error("host changes should be denied")
	}
}

func TestServiceIfSnapshot(t *testing.T) {
	s, msgs := startPipe(t, scan.EngineOptions{})
	if !s.Send(scan.ServiceCmd{Cmd: "if-snapshot"}) {
		t.Fatal("send failed")
	}
	deadline := time.After(10 * time.Second)
	for {
		select {
		case m := <-msgs:
			if m.IfSnapDone {
				return
			}
		case <-deadline:
			t.Fatal("no IfSnapDone")
		}
	}
}

func TestCheckReady(t *testing.T) {
	if err := checkReady(scan.ServiceMsg{}); err == nil {
		t.Error("non-Ready accepted")
	}
	if err := checkReady(scan.ServiceMsg{Ready: true, ProtoVersion: scan.ProtocolVersion + 1}); err == nil || !strings.Contains(err.Error(), "update") {
		t.Errorf("mismatch error = %v", err)
	}
	if err := checkReady(scan.ServiceMsg{Ready: true, ProtoVersion: scan.ProtocolVersion}); err != nil {
		t.Error(err)
	}
}

func TestHostChangeBlock(t *testing.T) {
	if hostChangeBlock("Lab", true, false, false) != "" {
		t.Error("allowed write blocked")
	}
	if !strings.Contains(hostChangeBlock("Lab", false, true, false), "Lab") {
		t.Error("denial must name the host")
	}
	if hostChangeBlock("Lab", true, false, true) == "" {
		t.Error("elevation requirement ignored")
	}
	if hostChangeBlock("Lab", true, true, true) != "" {
		t.Error("elevated write blocked")
	}
}

func TestDialogKeyTitleAndPlaceholder(t *testing.T) {
	a, b := &Service{Label: "This Computer"}, &Service{Label: "Lab"}
	if dialogKey("arp", a) == dialogKey("arp", b) {
		t.Error("keys must differ per instance")
	}
	if !strings.Contains(dialogTitle("ARP", b), "Lab") {
		t.Error("title lacks host")
	}
	if dhcpPlaceholder(true, true) == dhcpPlaceholder(false, true) {
		t.Error("placeholder ignores capability")
	}
}

func TestCheckReadyProtocol(t *testing.T) {
	ok := scan.ServiceMsg{Ready: true, ProtoVersion: scan.ProtocolVersion}
	if err := checkReady(ok); err != nil {
		t.Errorf("same major, minor 0: %v", err)
	}
	ok.ProtoMinor = scan.ProtocolMinor + 7 // a newer sensor on the same major still works
	if err := checkReady(ok); err != nil {
		t.Errorf("same major, newer minor: %v", err)
	}
	if err := checkReady(scan.ServiceMsg{Ready: true, ProtoVersion: scan.ProtocolVersion + 1}); err == nil {
		t.Error("different major accepted")
	}
}

// oldTransport answers with a hello from a sensor on another protocol major.
type oldTransport struct{}

func (oldTransport) Open(bool) (func() (net.Conn, error), error) {
	c, srv := net.Pipe()
	go func() {
		// hostname is an object here: a later major may retype any non-frozen field.
		fmt.Fprintf(srv, `{"ready":true,"proto_version":%d,"proto_minor":3,"app_version":"9.9.9","hostname":{"short":"x"}}`+"\n", scan.ProtocolVersion+1)
		io.Copy(io.Discard, srv)
	}()
	return func() (net.Conn, error) { return c, nil }, nil
}

// An incompatible sensor is still identified by its hello.
func TestServiceKeepsPeerOnIncompatible(t *testing.T) {
	downs := make(chan error, 1)
	s := &Service{Label: "Old", Transport: oldTransport{}, OnMsg: func(scan.ServiceMsg) {}, OnDown: func(err error) { downs <- err }}
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-downs:
		if err == nil {
			t.Fatal("nil error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no down")
	}
	if s.Running() {
		t.Error("incompatible sensor reported running")
	}
	if p := s.Peer(); p.AppVersion != "9.9.9" || p.ProtoMinor != 3 {
		t.Errorf("peer hello lost: %+v", p)
	}
}

func TestProtoOverlap(t *testing.T) {
	M := scan.ProtocolVersion
	cases := []struct {
		msg  scan.ServiceMsg
		want bool
	}{
		{scan.ServiceMsg{ProtoVersion: M}, true},
		{scan.ServiceMsg{ProtoVersion: M + 1}, false},              // newer, no old support declared
		{scan.ServiceMsg{ProtoVersion: M + 1, ProtoMin: M}, false}, // nothing picks the lower major yet
		{scan.ServiceMsg{ProtoVersion: M + 2, ProtoMin: M + 1}, false},
	}
	for _, c := range cases {
		if got := protoOverlap(c.msg); got != c.want {
			t.Errorf("%+v: %v, want %v", c.msg, got, c.want)
		}
	}
}

func TestCaptureEmpty(t *testing.T) {
	if got := dhcpPlaceholder(true, true); strings.Contains(got, "administrator") {
		t.Errorf("elevated sensor: %q", got)
	}
	if got := dhcpPlaceholder(true, false); !strings.Contains(got, "administrator") {
		t.Errorf("unprivileged sensor: %q", got)
	}
}
