package scan

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"
)

// PingInterval is how often a Hub pings its attached client. The client must
// answer with a "pong" command; a client silent for 3 intervals is dropped.
var PingInterval = 15 * time.Second

const (
	// maxRetained caps the number of keyed retained messages.
	maxRetained = 50000
	// dhcpRing is the number of DHCP events kept for replay.
	dhcpRing = 256
	// maxMalformed is the number of consecutive unparsable lines tolerated.
	maxMalformed = 5
)

// Hub is a long-lived sensor core serving one client at a time. Scans and
// passive capture run in a core session that outlives client connections;
// the Hub retains the state they produce and replays it to each new client.
//
// The core is an ordinary session over an in-memory pipe, so a daemon speaks
// exactly the same protocol as any other transport.
type Hub struct {
	// Logf, when set, receives attach/detach and policy events.
	Logf func(format string, args ...any)
	// OnStop, when set, is called when a local client sends "stop-sensor".
	// Nil means the command is refused.
	OnStop func()

	e       *Engine
	ping    time.Duration
	hubEnd  net.Conn
	coreMu  sync.Mutex // serialises writes to the core
	coreEnc *json.Encoder
	readyCh chan struct{}
	done    chan struct{}

	started time.Time
	mu      sync.Mutex
	ready   ServiceMsg
	cur     *hubClient
	keys    []string // insertion order of keyed retained messages
	kept    map[string]ServiceMsg
	dhcp    []ServiceMsg
}

type hubClient struct {
	conn  net.Conn
	local bool // peer is trusted by file permissions, not by TLS pairing
	q     chan ServiceMsg
	once  sync.Once
}

func (c *hubClient) closeQ() { c.once.Do(func() { close(c.q) }) }

// NewHub starts the core session. With passive set, broadcast listening and
// ARP polling (and DHCP capture when the sensor can) start immediately.
func NewHub(opts EngineOptions, passive bool) *Hub {
	opts.Daemon = true
	a, b := net.Pipe()
	h := &Hub{
		e:       NewEngine(opts),
		ping:    PingInterval,
		hubEnd:  b,
		coreEnc: json.NewEncoder(b),
		readyCh: make(chan struct{}),
		done:    make(chan struct{}),
		kept:    map[string]ServiceMsg{},
		started: time.Now(),
	}
	go func() { _ = h.e.RunSession(a) }()
	go h.pump()
	go h.pinger()
	if passive {
		go func() {
			select {
			case <-h.readyCh:
			case <-h.done:
				return
			}
			h.mu.Lock()
			r := h.ready
			h.mu.Unlock()
			cmds := []string{"bcast-start", "arp-start"}
			if r.Elevated && hasCap(r.Capabilities, "dhcp") {
				cmds = append(cmds, "dhcp-start")
			}
			if r.Elevated && hasCap(r.Capabilities, "l2disc") {
				cmds = append(cmds, "l2disc-start")
			}
			if r.Elevated && hasCap(r.Capabilities, "ndp") {
				cmds = append(cmds, "ndp-start")
			}
			for _, c := range cmds {
				h.toCore(ServiceCmd{Cmd: c})
			}
		}()
	}
	return h
}

func hasCap(caps []string, c string) bool {
	for _, x := range caps {
		if x == c {
			return true
		}
	}
	return false
}

// Ready returns the sensor's Ready message once the core is up.
func (h *Hub) Ready() ServiceMsg {
	<-h.readyCh
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.ready
}

// Close stops the core session and detaches any client.
func (h *Hub) Close() {
	select {
	case <-h.done:
		return
	default:
		close(h.done)
	}
	h.hubEnd.Close()
	h.mu.Lock()
	if h.cur != nil {
		h.cur.closeQ()
		h.cur = nil
	}
	h.mu.Unlock()
}

func (h *Hub) logf(f string, a ...any) {
	if h.Logf != nil {
		h.Logf(f, a...)
	}
}

func (h *Hub) toCore(c ServiceCmd) {
	h.coreMu.Lock()
	defer h.coreMu.Unlock()
	_ = h.hubEnd.SetWriteDeadline(time.Now().Add(writeTimeout))
	_ = h.coreEnc.Encode(c)
}

// pump reads the core's output, retains it, and forwards it to the client.
func (h *Hub) pump() {
	dec := json.NewDecoder(bufio.NewReaderSize(h.hubEnd, 64*1024))
	for {
		var m ServiceMsg
		if err := dec.Decode(&m); err != nil {
			return
		}
		if m.Ready {
			h.mu.Lock()
			first := h.ready.ProtoVersion == 0
			h.ready = m
			h.mu.Unlock()
			if first {
				close(h.readyCh)
			}
			continue
		}
		h.mu.Lock()
		h.retain(m)
		h.push(m)
		h.mu.Unlock()
	}
}

// push queues m for the current client, dropping it if it cannot keep up.
// h.mu must be held.
func (h *Hub) push(m ServiceMsg) {
	c := h.cur
	if c == nil {
		return
	}
	select {
	case c.q <- m:
	default:
		h.logf("client dropped: send queue full")
		h.cur = nil
		c.closeQ()
		c.conn.Close()
	}
}

func (h *Hub) keep(key string, m ServiceMsg) {
	if _, ok := h.kept[key]; !ok {
		if len(h.kept) >= maxRetained {
			return
		}
		h.keys = append(h.keys, key)
	}
	h.kept[key] = m
}

// forget removes one retained message. h.mu must be held.
func (h *Hub) forget(key string) {
	if _, ok := h.kept[key]; !ok {
		return
	}
	delete(h.kept, key)
	for i, k := range h.keys {
		if k == key {
			h.keys = append(h.keys[:i], h.keys[i+1:]...)
			break
		}
	}
}

func (h *Hub) dropKeys(prefix string) {
	out := h.keys[:0]
	for _, k := range h.keys {
		if len(k) >= len(prefix) && k[:len(prefix)] == prefix {
			delete(h.kept, k)
			continue
		}
		out = append(out, k)
	}
	h.keys = out
}

// retain records m for replay. Snapshots, probe events, cache operations and
// errors are one-shot responses and are not retained. h.mu must be held.
func (h *Hub) retain(m ServiceMsg) {
	switch {
	case m.Result != nil:
		h.keep("r:"+m.Result.IP.String(), m)
	case m.Done:
		h.keep("done", m)
	case m.WorkUpdate != nil:
		if m.WorkUpdate.State == WorkDead {
			h.forget("w:" + m.WorkUpdate.IP) // nothing there; not worth replaying
			break
		}
		h.keep("w:"+m.WorkUpdate.IP, m)
	case m.WorkerStatus != nil:
		h.keep("ws:"+m.WorkerStatus.Name, m)
	case m.HostRec != nil:
		for _, a := range m.HostRec.Addrs { // the entity replaces its other addresses
			if a != m.HostRec.IP {
				h.forget("h:" + a)
			}
		}
		h.keep("h:"+m.HostRec.IP, m)
	case m.HostRetired != nil:
		for _, a := range m.HostRetired {
			h.forget("h:" + a)
		}
	case m.SvcUpdate != nil:
		h.keep("s:"+m.SvcUpdate.ID, m)
	case m.PTRUpdate != nil:
		h.keep("p:"+m.PTRUpdate.IP, m)
	case m.ProbeHost != nil:
		h.keep("ph:"+m.ProbeHost.IP, m)
	case m.BcastReady:
		h.keep("bready", m)
	case m.ARPEntry != nil && !m.ARPSnapshot:
		h.keep("a:"+m.ARPEntry.IP, m)
	case m.MDNSView != nil:
		m.BcastSvc = nil // raw events are not retained
		h.keep("m:"+m.MDNSView.Key, m)
	case m.SSDPView != nil:
		m.BcastSvc = nil
		h.keep("ss:"+m.SSDPView.IP, m)
	case m.WSDView != nil:
		m.BcastSvc = nil
		h.keep("wsd:"+m.WSDView.IP, m)
	case m.L2Disc != nil: // latest advertisement per neighbour port
		h.keep("l2:"+m.L2Disc.Protocol+":"+m.L2Disc.SrcMAC+":"+m.L2Disc.PortID, m)
	case m.NDP != nil: // latest message per sender, kind and address
		h.keep("ndp:"+m.NDP.Kind+":"+m.NDP.SrcMAC+":"+m.NDP.SrcIP+":"+m.NDP.Target, m)
	case m.DHCP != nil:
		if len(h.dhcp) >= dhcpRing {
			h.dhcp = h.dhcp[1:]
		}
		h.dhcp = append(h.dhcp, m)
	}
}

// noteCmd updates retained state for commands that invalidate it.
func (h *Hub) noteCmd(c ServiceCmd) {
	h.mu.Lock()
	defer h.mu.Unlock()
	switch c.Cmd {
	case "scan":
		h.dropKeys("r:")
		h.dropKeys("w:")
		h.dropKeys("done")
	case "arp-stop":
		h.dropKeys("a:")
	}
}

func (h *Hub) pinger() {
	t := time.NewTicker(h.ping)
	defer t.Stop()
	for {
		select {
		case <-h.done:
			return
		case <-t.C:
			h.mu.Lock()
			h.push(ServiceMsg{Ping: true})
			h.mu.Unlock()
		}
	}
}

// Attach serves one client until it detaches, is replaced by another client,
// or is dropped. A previous client is told it was detached. The transport has
// already authenticated conn. Attach closes conn.
func (h *Hub) Attach(conn net.Conn) error { return h.attach(conn, false) }

// AttachLocal is Attach for a peer authenticated by the local socket's file
// permissions. Only such a peer may send "stop-sensor".
func (h *Hub) AttachLocal(conn net.Conn) error { return h.attach(conn, true) }

func (h *Hub) attach(conn net.Conn, local bool) error {
	select {
	case <-h.readyCh:
	case <-h.done:
		conn.Close()
		return errors.New("hub closed")
	case <-time.After(10 * time.Second):
		conn.Close()
		return errors.New("sensor core not ready")
	}

	h.mu.Lock()
	replay := make([]ServiceMsg, 0, len(h.keys)+len(h.dhcp)+3)
	replay = append(replay, h.ready, ServiceMsg{SyncBegin: true})
	for _, k := range h.keys {
		replay = append(replay, h.kept[k])
	}
	replay = append(replay, h.dhcp...)
	replay = append(replay, ServiceMsg{SyncEnd: true})
	c := &hubClient{conn: conn, local: local, q: make(chan ServiceMsg, len(replay)+sendQueueLen)}
	for _, m := range replay {
		c.q <- m
	}
	if old := h.cur; old != nil {
		select {
		case old.q <- ServiceMsg{Detached: "another client attached to this sensor"}:
		default:
		}
		old.closeQ()
		h.logf("client taken over by new attach")
	}
	h.cur = c
	h.mu.Unlock()
	h.logf("client attached (%d retained messages replayed)", len(replay)-3)

	wdone := make(chan struct{})
	go h.writeClient(c, wdone)
	err := h.readClient(c)

	h.mu.Lock()
	if h.cur == c {
		h.cur = nil
	}
	h.mu.Unlock()
	c.closeQ()
	conn.Close() // unblocks a writer stuck on a client that stopped reading
	<-wdone
	h.logf("client detached")
	return err
}

func (h *Hub) writeClient(c *hubClient, done chan struct{}) {
	defer close(done)
	enc := json.NewEncoder(c.conn)
	for m := range c.q {
		_ = c.conn.SetWriteDeadline(time.Now().Add(writeTimeout))
		if err := enc.Encode(m); err != nil {
			c.conn.Close()
			// Drain so producers never block, then exit.
			for range c.q {
			}
			return
		}
	}
	// Queue closed: everything pending is flushed. Closing the conn ends the
	// reader if the client was replaced.
	c.conn.Close()
}

// readClient forwards client commands to the core until the client detaches.
func (h *Hub) readClient(c *hubClient) error {
	br := bufio.NewReaderSize(c.conn, 64*1024)
	bad := 0
	reply := func(msg string) {
		h.mu.Lock()
		if h.cur == c {
			h.push(ServiceMsg{Err: msg})
		}
		h.mu.Unlock()
	}
	for {
		_ = c.conn.SetReadDeadline(time.Now().Add(3 * h.ping))
		var buf []byte
		var line []byte
		for {
			part, err := br.ReadSlice('\n')
			buf = append(buf, part...)
			if len(buf) > MaxMessageSize {
				h.logf("client closed: message too large")
				return errMsgTooLarge
			}
			if errors.Is(err, bufio.ErrBufferFull) {
				continue
			}
			if err != nil {
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() {
					h.logf("client closed: ping timeout")
				}
				return nil
			}
			line = bytes.TrimSpace(buf)
			break
		}
		if len(line) == 0 {
			continue
		}
		var cmd ServiceCmd
		if err := json.Unmarshal(line, &cmd); err != nil {
			bad++
			reply("malformed message")
			if bad >= maxMalformed {
				h.logf("client closed: repeated malformed messages")
				return fmt.Errorf("service: %d consecutive malformed messages", bad)
			}
			continue
		}
		bad = 0
		switch cmd.Cmd {
		case "pong":
			continue
		case "shutdown":
			return nil // detach; the core keeps running
		case "stop-sensor":
			if !c.local || h.OnStop == nil {
				reply("stop-sensor is not permitted on this sensor")
				continue
			}
			h.logf("stop requested by local client")
			h.OnStop()
			return nil
		}
		if msg := h.e.authorize(cmd.Cmd); msg != "" {
			h.logf("denied: %s", msg)
		}
		h.noteCmd(cmd)
		h.toCore(cmd)
	}
}
