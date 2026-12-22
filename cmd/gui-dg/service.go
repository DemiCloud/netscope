package guidg

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/demicloud/net-scope/internal/netinfo"
	"github.com/demicloud/net-scope/internal/scan"
)

// Service is the sensor-service IPC client: it spawns "net-scope service",
// accepts its pinned-TLS connection and streams ServiceMsg values to OnMsg.
// It has no GUI imports. OnMsg and OnDown run on the receive goroutine.
type Service struct {
	OnMsg  func(scan.ServiceMsg)
	OnDown func(err error)

	mu       sync.Mutex
	conn     interface{ Close() error }
	enc      *json.Encoder
	elevated bool
	gen      int // bumped per start; messages from a replaced service are ignored
}

// Start spawns the service at user level.
func (s *Service) Start() error { return s.start(false) }

// Elevate replaces the running service with an elevated one (UAC on Windows,
// polkit on Linux, the administrator prompt on macOS). The old service is shut
// down first; if the user declines the prompt the caller sees OnDown.
func (s *Service) Elevate() error {
	s.Shutdown()
	return s.start(true)
}

// start spawns the service and returns once the listener is up; the handshake
// completes in the background and OnMsg sees the Ready message.
func (s *Service) start(elevated bool) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	tcpLn, tlsCfg, fingerprint, err := scan.NewServiceTLS()
	if err != nil {
		return err
	}
	tlsLn := tls.NewListener(tcpLn, tlsCfg)
	if err := launchService(exe, []string{"service", tcpLn.Addr().String(), fingerprint}, elevated); err != nil {
		tlsLn.Close()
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
		tcpLn.SetDeadline(time.Now().Add(60 * time.Second))
		conn, err := tlsLn.Accept()
		tlsLn.Close()
		if err != nil {
			down(err)
			return
		}
		dec := json.NewDecoder(conn)
		var msg scan.ServiceMsg
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		if err := dec.Decode(&msg); err != nil || !msg.Ready {
			conn.Close()
			down(errors.New("service handshake failed"))
			return
		}
		conn.SetDeadline(time.Time{})
		s.mu.Lock()
		if s.gen != gen {
			s.mu.Unlock()
			conn.Close()
			return
		}
		s.conn, s.enc, s.elevated = conn, json.NewEncoder(conn), msg.Elevated
		s.mu.Unlock()
		s.OnMsg(msg)
		for {
			var m scan.ServiceMsg
			if err := dec.Decode(&m); err != nil {
				break
			}
			s.OnMsg(m)
		}
		s.mu.Lock()
		if s.gen == gen {
			s.conn, s.enc = nil, nil
		}
		s.mu.Unlock()
		down(nil)
	}()
	return nil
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
func cmdRouteDelete(e netinfo.RouteEntry) scan.ServiceCmd {
	return scan.ServiceCmd{Cmd: "route-delete", Target: e.Dest + "|" + e.Mask + "|" + e.Gateway}
}
func cmdHostsDelete(e netinfo.HostsEntry) scan.ServiceCmd {
	return scan.ServiceCmd{Cmd: "hosts-delete", Target: e.IP + "\t" + strings.Join(e.Hostnames, " ")}
}
func cmdHostsAdd(ip string, names []string) scan.ServiceCmd {
	return scan.ServiceCmd{Cmd: "hosts-add", HostsAdd: &scan.HostsAddParams{IP: ip, Hostnames: names}}
}

// Shutdown asks the service to exit and drops the connection.
func (s *Service) Shutdown() {
	s.Send(scan.ServiceCmd{Cmd: "shutdown"})
	s.mu.Lock()
	if s.conn != nil {
		s.conn.Close()
	}
	s.conn, s.enc, s.elevated = nil, nil, false
	s.mu.Unlock()
}
