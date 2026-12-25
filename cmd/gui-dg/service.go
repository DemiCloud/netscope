package guidg

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/demicloud/netscope/internal/netinfo"
	"github.com/demicloud/netscope/internal/scan"
)

// Transport opens the connection to a sensor. The protocol is the same over
// every transport; only how the byte stream is established differs.
type Transport interface {
	// Open starts a connection attempt. It returns quickly with an error for
	// an immediate failure (for example the sensor process cannot be started);
	// otherwise wait blocks until the connection is up and returns it.
	// elevated asks for a privileged sensor and is ignored by remote transports.
	Open(elevated bool) (wait func() (net.Conn, error), err error)
}

// localTransport spawns "netscope service" on this computer and accepts its
// pinned-TLS connection on a loopback listener.
type localTransport struct{}

func (localTransport) Open(elevated bool) (func() (net.Conn, error), error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	tcpLn, tlsCfg, fingerprint, err := scan.NewServiceTLS()
	if err != nil {
		return nil, err
	}
	tlsLn := tls.NewListener(tcpLn, tlsCfg)
	if err := launchService(exe, []string{"service", tcpLn.Addr().String(), fingerprint}, elevated); err != nil {
		tlsLn.Close()
		return nil, err
	}
	return func() (net.Conn, error) {
		tcpLn.SetDeadline(time.Now().Add(60 * time.Second))
		conn, err := tlsLn.Accept()
		tlsLn.Close()
		return conn, err
	}, nil
}

// Service is the sensor-service IPC client: it connects through a Transport
// (by default a local "netscope service" subprocess) and streams ServiceMsg
// values to OnMsg. It has no GUI imports. OnMsg and OnDown run on the receive
// goroutine.
type Service struct {
	// Label names the sensor in dialog titles and the status bar
	// ("This Computer", or the saved sensor's name).
	Label string
	// Transport opens the connection; nil means a local subprocess.
	Transport Transport
	// Via names the transport in the status bar ("SSH"); empty for This Computer.
	Via string

	OnMsg  func(scan.ServiceMsg)
	OnDown func(err error)

	mu       sync.Mutex
	conn     interface{ Close() error }
	enc      *json.Encoder
	elevated bool
	ready    scan.ServiceMsg // the handshake message of the live connection
	peer     scan.ServiceMsg // hello of a sensor refused for protocol incompatibility
	gen      int             // bumped per start; messages from a replaced service are ignored
}

// Start connects at user level.
func (s *Service) Start() error { return s.start(false) }

// Elevate replaces the running service with an elevated one (UAC on Windows,
// polkit on Linux, the administrator prompt on macOS). The old service is shut
// down first; if the user declines the prompt the caller sees OnDown.
func (s *Service) Elevate() error { return s.Relaunch(true) }

// Relaunch replaces the running service with a fresh one, elevated or not, so
// a newly installed binary takes over. A local daemon is stopped, not detached.
func (s *Service) Relaunch(elevated bool) error {
	if d, ok := s.Transport.(interface{ daemonAttached() bool }); ok && d.daemonAttached() {
		s.StopSensor() // the elevated child must not compete with the daemon's listeners
	} else {
		s.Shutdown()
	}
	return s.start(elevated)
}

// protoOverlap reports whether the sensor speaks this GUI's protocol major.
// Only an equal major is accepted: nothing tells the sensor to pick a lower
// one, so overlapping ranges would connect but not interoperate.
func protoOverlap(m scan.ServiceMsg) bool {
	return m.ProtoVersion == scan.ProtocolVersion
}

// checkReady validates the handshake message.
func checkReady(m scan.ServiceMsg) error {
	if !m.Ready {
		return errors.New("service handshake failed")
	}
	if !protoOverlap(m) {
		return fmt.Errorf("sensor speaks protocol %d.%d, this GUI speaks %d.%d: update the older side (no common major)", m.ProtoVersion, m.ProtoMinor, scan.ProtocolVersion, scan.ProtocolMinor)
	}
	return nil
}

// start opens the transport and returns once the attempt is under way; the
// handshake completes in the background and OnMsg sees the Ready message.
func (s *Service) start(elevated bool) error {
	t := s.Transport
	if t == nil {
		t = localTransport{}
	}
	wait, err := t.Open(elevated)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.gen++
	gen := s.gen
	s.mu.Unlock()
	down := func(err error) {
		s.mu.Lock()
		cur := s.gen == gen
		s.mu.Unlock()
		if cur {
			s.down(err)
		}
	}

	go func() {
		conn, err := wait()
		if err != nil {
			down(err)
			return
		}
		dec := json.NewDecoder(conn)
		var raw json.RawMessage
		// A timer, not conn deadlines: pipe-backed conns (ssh) have none.
		hs := time.AfterFunc(10*time.Second, func() { conn.Close() })
		err = dec.Decode(&raw)
		hs.Stop()
		if err != nil {
			conn.Close()
			down(connErr(conn, errors.New("service handshake failed")))
			return
		}
		// The frozen core first: another major may change every other field.
		var h scan.Hello
		if json.Unmarshal(raw, &h) != nil {
			conn.Close()
			down(errors.New("service handshake failed"))
			return
		}
		msg := scan.ServiceMsg{Ready: h.Ready, ProtoVersion: h.ProtoVersion, ProtoMinor: h.ProtoMinor, ProtoMin: h.ProtoMin, AppVersion: h.AppVersion}
		if checkReady(msg) == nil {
			if json.Unmarshal(raw, &msg) != nil {
				conn.Close()
				down(errors.New("service handshake failed"))
				return
			}
		}
		if err := checkReady(msg); err != nil {
			conn.Close()
			if msg.Ready {
				// Keep who answered: the hello is frozen so even an
				// incompatible sensor can be named and told to update.
				s.mu.Lock()
				if s.gen == gen {
					s.peer = msg
				}
				s.mu.Unlock()
			}
			down(err)
			return
		}
		s.mu.Lock()
		if s.gen != gen {
			s.mu.Unlock()
			conn.Close()
			return
		}
		s.peer = scan.ServiceMsg{}
		s.conn, s.enc, s.elevated, s.ready = conn, json.NewEncoder(conn), msg.Elevated, msg
		s.mu.Unlock()
		s.OnMsg(msg)

		// Watchdog: once the sensor pings, silence for pingTimeout means the
		// link is dead (a hung ssh session never errors by itself).
		var lastSeen atomic.Int64
		var pinged atomic.Bool
		lastSeen.Store(time.Now().UnixNano())
		stopWD := make(chan struct{})
		go func() {
			t := time.NewTicker(pingTimeout / 6)
			defer t.Stop()
			for {
				select {
				case <-stopWD:
					return
				case <-t.C:
					if pinged.Load() && time.Since(time.Unix(0, lastSeen.Load())) > pingTimeout {
						conn.Close()
						return
					}
				}
			}
		}()

		var detached string
		for {
			var m scan.ServiceMsg
			if err := dec.Decode(&m); err != nil {
				break
			}
			lastSeen.Store(time.Now().UnixNano())
			if m.Ping {
				pinged.Store(true)
				s.Send(scan.ServiceCmd{Cmd: "pong"})
				continue
			}
			if m.Detached != "" {
				detached = m.Detached
			}
			s.OnMsg(m)
		}
		close(stopWD)
		s.mu.Lock()
		if s.gen == gen {
			s.conn, s.enc = nil, nil
		}
		s.mu.Unlock()
		conn.Close()
		if detached != "" {
			down(&DetachedError{Reason: detached})
		} else {
			down(connErr(conn, nil))
		}
	}()
	return nil
}

// pingTimeout is how long a pinging sensor may stay silent before the
// connection is considered dead (the sensor pings every 15s).
const pingTimeout = 45 * time.Second

// DetachedError reports that the sensor ended this attachment on purpose,
// for example because another client took over. Callers must not reconnect
// automatically.
type DetachedError struct{ Reason string }

func (e *DetachedError) Error() string { return "detached: " + e.Reason }

// connErr returns the transport's own explanation (ssh stderr) when the conn
// offers one, else fallback.
func connErr(c net.Conn, fallback error) error {
	if e, ok := c.(interface{ Err() error }); ok {
		if err := e.Err(); err != nil {
			return err
		}
	}
	return fallback
}

func (s *Service) down(err error) {
	if s.OnDown != nil {
		s.OnDown(err)
	}
}

// Running reports whether the service connection is live.
func (s *Service) Running() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.enc != nil
}

// Has reports whether the connected sensor offers the capability. Features
// are gated on this, never on the GUI's own OS.
func (s *Service) Has(capability string) bool {
	if s == nil { // menus are built before the first sensor exists
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.enc != nil && contains(s.ready.Capabilities, capability)
}

// HostChangesAllowed reports whether the sensor accepts host-changing commands.
func (s *Service) HostChangesAllowed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.enc != nil && s.ready.HostChangesAllowed
}

// Info returns the handshake message of the live connection (zero if none).
func (s *Service) Info() scan.ServiceMsg {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ready
}

// Peer returns the hello of the sensor on the other end: the live connection's,
// else that of the last sensor refused as protocol-incompatible (zero if none).
func (s *Service) Peer() scan.ServiceMsg {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.enc != nil {
		return s.ready
	}
	return s.peer
}

// Elevated reports whether the service runs with admin/root rights.
func (s *Service) Elevated() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.elevated
}

// Send encodes one command; false if the service is not connected.
func (s *Service) Send(cmd scan.ServiceCmd) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.enc == nil {
		return false
	}
	return s.enc.Encode(cmd) == nil
}

// Scan starts a scan of target; id is echoed back in results.
func (s *Service) Scan(target string, cfg scan.Config, id uint64) bool {
	return s.Send(scan.ServiceCmd{Cmd: "scan", Target: target, Config: &cfg, ScanID: id})
}

// Stop cancels the running scan.
func (s *Service) Stop() bool { return s.Send(scan.ServiceCmd{Cmd: "stop"}) }

// Snapshot and write requests for the table dialogs. Results arrive as
// ServiceMsg entry/done fields and CacheOp results.

func (s *Service) ARPSnapshot() bool    { return s.Send(scan.ServiceCmd{Cmd: "arp-snapshot"}) }
func (s *Service) DNSSnapshot() bool    { return s.Send(scan.ServiceCmd{Cmd: "dns-snapshot"}) }
func (s *Service) RouteSnapshot() bool  { return s.Send(scan.ServiceCmd{Cmd: "route-snapshot"}) }
func (s *Service) SocketSnapshot() bool { return s.Send(scan.ServiceCmd{Cmd: "socket-snapshot"}) }
func (s *Service) HostsSnapshot() bool  { return s.Send(scan.ServiceCmd{Cmd: "hosts-snapshot"}) }
func (s *Service) EventLogSnapshot() bool {
	return s.Send(scan.ServiceCmd{Cmd: "eventlog-snapshot"})
}

// cmdARPDelete and friends build the write commands (pure, unit-tested).
func cmdARPDelete(ip string) scan.ServiceCmd { return scan.ServiceCmd{Cmd: "arp-delete", Target: ip} }
func cmdARPClear() scan.ServiceCmd           { return scan.ServiceCmd{Cmd: "arp-clear"} }
func cmdDNSDelete(name string) scan.ServiceCmd {
	return scan.ServiceCmd{Cmd: "dns-delete", Target: name}
}
func cmdDNSClear() scan.ServiceCmd { return scan.ServiceCmd{Cmd: "dns-clear"} }
func cmdRouteAdd(target string) scan.ServiceCmd {
	return scan.ServiceCmd{Cmd: "route-add", Target: target}
}
func cmdRouteDelete(e netinfo.RouteEntry) scan.ServiceCmd {
	return scan.ServiceCmd{Cmd: "route-delete", Target: e.Dest + "|" + e.Mask + "|" + e.Gateway}
}
func cmdHostsDelete(e netinfo.HostsEntry) scan.ServiceCmd {
	return scan.ServiceCmd{Cmd: "hosts-delete", Target: e.IP + "\t" + strings.Join(e.Hostnames, " ")}
}
func cmdHostMerge(ip, to string) scan.ServiceCmd {
	return scan.ServiceCmd{Cmd: "host-merge", HostIP: ip, HostTo: to}
}
func cmdHostSeparate(ip string) scan.ServiceCmd { return scan.ServiceCmd{Cmd: "host-move", HostIP: ip} }
func cmdHostClear(ip string) scan.ServiceCmd {
	return scan.ServiceCmd{Cmd: "host-clear-override", HostIP: ip}
}
func cmdHostsAdd(ip string, names []string) scan.ServiceCmd {
	return scan.ServiceCmd{Cmd: "hosts-add", HostsAdd: &scan.HostsAddParams{IP: ip, Hostnames: names}}
}

// IsDaemon reports whether the sensor is a long-lived daemon (a saved remote
// sensor, or the local daemon) that runs its own passive listeners and
// outlives this connection.
func (s *Service) IsDaemon() bool {
	if s.Via != "" {
		return true
	}
	d, ok := s.Transport.(interface{ daemonAttached() bool })
	return ok && d.daemonAttached()
}

// StopSensor ends a local daemon (it would otherwise keep running after
// Shutdown, which only detaches) and drops the connection.
func (s *Service) StopSensor() {
	s.Send(scan.ServiceCmd{Cmd: "stop-sensor"})
	s.Shutdown()
}

// Shutdown asks the service to exit and drops the connection. A daemon only
// detaches and keeps running.
func (s *Service) Shutdown() {
	s.Send(scan.ServiceCmd{Cmd: "shutdown"})
	s.mu.Lock()
	if s.conn != nil {
		s.conn.Close()
	}
	s.conn, s.enc, s.elevated, s.ready = nil, nil, false, scan.ServiceMsg{}
	s.mu.Unlock()
}
