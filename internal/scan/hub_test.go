package scan

import (
	"bufio"
	"encoding/json"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/demicloud/netscope/internal/netinfo"
)

var arpT = netinfo.ARPResult{IP: "192.0.2.5", MAC: "00:00:5e:00:53:01"}

type hubClientT struct {
	t    *testing.T
	conn net.Conn
	dec  *json.Decoder
	done chan error
}

func attachT(t *testing.T, h *Hub) *hubClientT {
	t.Helper()
	cl, sv := net.Pipe()
	c := &hubClientT{t: t, conn: cl, dec: json.NewDecoder(bufio.NewReader(cl)), done: make(chan error, 1)}
	go func() { c.done <- h.Attach(sv) }()
	t.Cleanup(func() { cl.Close() })
	return c
}

func (c *hubClientT) recv() ServiceMsg {
	c.t.Helper()
	for {
		var m ServiceMsg
		_ = c.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		if err := c.dec.Decode(&m); err != nil {
			c.t.Fatalf("recv: %v", err)
		}
		// The core announces its PTR resolver at startup; not under test.
		if m.WorkerStatus != nil && m.WorkerStatus.Name == "PTR Resolver" {
			continue
		}
		return m
	}
}

func (c *hubClientT) send(raw string) {
	c.t.Helper()
	_ = c.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.conn.Write([]byte(raw)); err != nil {
		c.t.Fatalf("send: %v", err)
	}
}

func newTestHub(t *testing.T, allow bool) *Hub {
	h := NewHub(EngineOptions{HostChangesAllowed: allow}, false)
	t.Cleanup(h.Close)
	return h
}

func injectLive(h *Hub, m ServiceMsg) {
	h.mu.Lock()
	h.retain(m)
	h.push(m)
	h.mu.Unlock()
}

func TestHubReplayAndLive(t *testing.T) {
	h := newTestHub(t, false)
	h.Ready()
	injectLive(h, ServiceMsg{WorkerStatus: &WorkerStatus{Name: "ARP", Running: true}})
	injectLive(h, ServiceMsg{PTRUpdate: &PTRResult{IP: "192.0.2.1", Hostname: "a"}})
	injectLive(h, ServiceMsg{PTRUpdate: &PTRResult{IP: "192.0.2.1", Hostname: "b"}}) // replaces, no duplicate

	c := attachT(t, h)
	if m := c.recv(); !m.Ready || m.ProtoVersion != ProtocolVersion {
		t.Fatalf("want ready, got %+v", m)
	}
	if !c.recv().SyncBegin {
		t.Fatal("want sync begin")
	}
	var got []ServiceMsg
	for {
		m := c.recv()
		if m.SyncEnd {
			break
		}
		got = append(got, m)
	}
	if len(got) != 2 || got[0].WorkerStatus == nil || got[1].PTRUpdate == nil || got[1].PTRUpdate.Hostname != "b" {
		t.Fatalf("bad replay: %+v", got)
	}
	injectLive(h, ServiceMsg{PTRUpdate: &PTRResult{IP: "192.0.2.2", Hostname: "c"}})
	if m := c.recv(); m.PTRUpdate == nil || m.PTRUpdate.IP != "192.0.2.2" {
		t.Fatalf("want live message, got %+v", m)
	}
}

func TestHubDetachKeepsStateReattach(t *testing.T) {
	h := newTestHub(t, false)
	h.Ready()
	c := attachT(t, h)
	for !c.recv().SyncEnd {
	}
	c.send(`{"cmd":"shutdown"}` + "\n")
	select {
	case <-c.done:
	case <-time.After(5 * time.Second):
		t.Fatal("attach did not end on shutdown")
	}
	injectLive(h, ServiceMsg{PTRUpdate: &PTRResult{IP: "192.0.2.9", Hostname: "x"}}) // while detached
	c2 := attachT(t, h)
	seen := false
	for {
		m := c2.recv()
		if m.PTRUpdate != nil {
			seen = true
		}
		if m.SyncEnd {
			break
		}
	}
	if !seen {
		t.Fatal("state produced while detached was not replayed")
	}
}

func TestHubTakeover(t *testing.T) {
	h := newTestHub(t, false)
	h.Ready()
	c1 := attachT(t, h)
	for !c1.recv().SyncEnd {
	}
	c2 := attachT(t, h)
	for !c2.recv().SyncEnd {
	}
	var m ServiceMsg
	for !m.Detached_() {
		m = c1.recv()
	}
	select {
	case <-c1.done:
	case <-time.After(5 * time.Second):
		t.Fatal("old client not closed")
	}
}

// Detached_ is a test helper keeping the loop above readable.
func (m ServiceMsg) Detached_() bool { return m.Detached != "" }

func TestHubHostChangesDeniedByDefault(t *testing.T) {
	h := newTestHub(t, false)
	h.Ready()
	c := attachT(t, h)
	for !c.recv().SyncEnd {
	}
	c.send(`{"cmd":"arp-clear"}` + "\n")
	for {
		m := c.recv()
		if m.Err != "" {
			if !strings.Contains(m.Err, "denied") {
				t.Fatalf("unexpected err %q", m.Err)
			}
			return
		}
	}
}

func TestHubIgnoresClientDataDirAndOversize(t *testing.T) {
	h := newTestHub(t, false)
	h.Ready()
	if d := h.e.ouiDir("/etc/evil"); strings.HasPrefix(d, "/etc/evil") {
		t.Fatalf("daemon honoured client data_dir: %s", d)
	}
	c := attachT(t, h)
	for !c.recv().SyncEnd {
	}
	go c.send(strings.Repeat("x", MaxMessageSize+10) + "\n")
	select {
	case <-c.done:
	case <-time.After(5 * time.Second):
		t.Fatal("oversized message did not close the session")
	}
}

func TestHubMalformedJSON(t *testing.T) {
	h := newTestHub(t, false)
	h.Ready()
	c := attachT(t, h)
	for !c.recv().SyncEnd {
	}
	c.send("{not json\n")
	if m := c.recv(); m.Err == "" {
		t.Fatalf("want error reply, got %+v", m)
	}
	// Still usable afterwards.
	c.send(`{"cmd":"bogus"}` + "\n")
	if m := c.recv(); !strings.Contains(m.Err, "unknown command") {
		t.Fatalf("session should survive malformed JSON, got %+v", m)
	}
	for i := 0; i < maxMalformed; i++ {
		c.send("{bad\n")
	}
	go func() {
		for {
			if _, err := c.dec.Token(); err != nil {
				return
			}
		}
	}()
	select {
	case <-c.done:
	case <-time.After(5 * time.Second):
		t.Fatal("repeated malformed JSON did not close the session")
	}
}

func TestHubPing(t *testing.T) {
	old := PingInterval
	PingInterval = 50 * time.Millisecond
	t.Cleanup(func() { PingInterval = old })
	h := newTestHub(t, false)
	h.Ready()
	c := attachT(t, h)
	for !c.recv().SyncEnd {
	}
	for !c.recv().Ping {
	}
	c.send(`{"cmd":"pong"}` + "\n")
}

func TestHubArpStopClearsRetained(t *testing.T) {
	h := newTestHub(t, false)
	h.Ready()
	injectLive(h, ServiceMsg{ARPEntry: &arpT})
	h.noteCmd(ServiceCmd{Cmd: "arp-stop"})
	h.mu.Lock()
	n := 0
	for k := range h.kept {
		if strings.HasPrefix(k, "a:") {
			n++
		}
	}
	h.mu.Unlock()
	if n != 0 {
		t.Fatalf("arp entries retained after arp-stop: %d", n)
	}
}

func TestHubForgetsDeadWorkItems(t *testing.T) {
	h := &Hub{kept: map[string]ServiceMsg{}}
	h.retain(ServiceMsg{WorkUpdate: &WorkItem{IP: "192.0.2.5", State: WorkQueued}})
	h.retain(ServiceMsg{WorkUpdate: &WorkItem{IP: "192.0.2.6", State: WorkQueued}})
	h.retain(ServiceMsg{WorkUpdate: &WorkItem{IP: "192.0.2.5", State: WorkDead}})
	if _, ok := h.kept["w:192.0.2.5"]; ok || len(h.keys) != 1 || h.keys[0] != "w:192.0.2.6" {
		t.Fatalf("kept %v keys %v", h.kept, h.keys)
	}
}
