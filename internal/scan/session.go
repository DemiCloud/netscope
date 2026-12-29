package scan

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/demicloud/netscope/internal/netinfo"
)

// sendQueueLen bounds the per-session outgoing message queue.
const sendQueueLen = 1024

// writeTimeout bounds one write to the client and the wait for queue space.
// A client that cannot keep up for this long is dropped. A variable so tests
// can shorten it.
var writeTimeout = 10 * time.Second

var (
	errMsgTooLarge = errors.New("service: client message exceeds size limit")
	errSlowClient  = errors.New("service: client too slow, dropped")
	errSessionDone = errors.New("service: session closed")
)

// session is one client connection to an Engine: the command loop, a bounded
// send queue drained by a single writer goroutine, and the per-connection
// worker goroutines (scan, DHCP, broadcast, ARP poll, PTR resolver).
type session struct {
	e    *Engine
	conn net.Conn
	br   *bufio.Reader

	ctx    context.Context
	cancel context.CancelFunc

	sendQ chan ServiceMsg
	quit  chan struct{} // closed to ask the writer to drain and stop
	wdone chan struct{} // closed when the writer has exited

	dropErr atomic.Value // error that ended the session abnormally (slow client)

	// cover is the port-coverage predicate of the latest scan, used so that a
	// port the scan never probed is not reported as closed.
	cover atomic.Value // func(int) bool
}

// scanCover returns the predicate for the ports cfg probes.
func scanCover(cfg *Config) func(int) bool {
	if cfg.AllPorts {
		return func(int) bool { return true }
	}
	set := make(map[int]bool, len(cfg.Ports))
	for _, p := range cfg.Ports {
		set[p] = true
	}
	return func(p int) bool { return set[p] }
}

// RunSession serves one already-authenticated connection until the client
// sends "shutdown" or the connection closes, then closes it.
//
// Scans and probes run in separate goroutines so the command loop remains
// responsive (e.g. a "stop" command cancels an in-progress scan immediately).
// All outgoing messages go through a bounded queue; a client that stops
// reading is dropped, and a message larger than MaxMessageSize ends the
// session.
func (e *Engine) RunSession(conn net.Conn) error {
	startFlapWatch()
	ctx, cancel := context.WithCancel(context.Background())
	s := &session{
		e:      e,
		conn:   conn,
		br:     bufio.NewReaderSize(conn, 64*1024),
		ctx:    ctx,
		cancel: cancel,
		sendQ:  make(chan ServiceMsg, sendQueueLen),
		quit:   make(chan struct{}),
		wdone:  make(chan struct{}),
	}
	go s.writer()
	go e.watch(ctx, s)
	err := s.run()
	// Flush what is already queued, then tear down.
	close(s.quit)
	<-s.wdone
	cancel()
	conn.Close()
	return err
}

// writer drains the send queue to the connection with a write deadline per
// message, and exits on drop (ctx cancelled) or after draining on quit.
func (s *session) writer() {
	defer close(s.wdone)
	enc := json.NewEncoder(s.conn)
	write := func(m ServiceMsg) bool {
		_ = s.conn.SetWriteDeadline(time.Now().Add(writeTimeout))
		if err := enc.Encode(m); err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				s.drop(errSlowClient)
			} else {
				s.drop(errSessionDone)
			}
			return false
		}
		return true
	}
	for {
		select {
		case m := <-s.sendQ:
			if !write(m) {
				return
			}
		case <-s.quit:
			for {
				select {
				case m := <-s.sendQ:
					if !write(m) {
						return
					}
				default:
					return
				}
			}
		case <-s.ctx.Done():
			return
		}
	}
}

// drop ends the session abnormally; the first reason wins.
func (s *session) drop(reason error) {
	s.dropErr.CompareAndSwap(nil, reason)
	s.cancel()
	s.conn.Close()
}

// endErr is the result of a command loop that ended on a read error: nil for
// a normal close, errSlowClient if the writer side dropped the client.
func (s *session) endErr() error {
	if err, _ := s.dropErr.Load().(error); err != nil && !errors.Is(err, errSessionDone) {
		return err
	}
	return nil
}

// send queues msg for the client. It returns an error once the session has
// ended, and drops the client if the queue stays full for writeTimeout.
func (s *session) send(msg ServiceMsg) error {
	if err := s.enqueue(msg); err != nil {
		return err
	}
	return s.observe(&msg)
}

// observe folds msg into the host table and queues the host records and
// events that changed, without forwarding msg itself.
func (s *session) observe(msg *ServiceMsg) error {
	var cover func(int) bool
	if c, ok := s.cover.Load().(func(int) bool); ok {
		cover = c
	}
	recs, evs := s.e.hosts.observeEv(msg, time.Now(), cover)
	for _, r := range recs {
		r := r
		if err := s.enqueue(ServiceMsg{HostRec: &r}); err != nil {
			return err
		}
	}
	for _, ev := range evs {
		ev = s.e.events.add(ev)
		if err := s.enqueue(ServiceMsg{Event: &ev}); err != nil {
			return err
		}
	}
	return nil
}

// confirmLease moves a DHCP client to its new address in the host table once it
// answers there, and tells the client what changed.
func (s *session) confirmLease(ctx context.Context, d netinfo.DHCPEvent) {
	s.e.confirmLease(ctx, d,
		func(m *ServiceMsg) { _ = s.observe(m) },
		func(ev HostEvent) {
			ev = s.e.events.add(ev)
			_ = s.enqueue(ServiceMsg{Event: &ev})
		},
		func(gone []string, recs []HostRecord) {
			_ = s.enqueue(ServiceMsg{HostRetired: gone})
			for _, r := range recs {
				r := r
				_ = s.enqueue(ServiceMsg{HostRec: &r})
			}
		})
}

// observeNeighborsV6 feeds the OS IPv6 neighbour cache to the host table. The
// bindings are host evidence only; they are not forwarded as ARP rows.
func (s *session) observeNeighborsV6() error {
	for _, e := range netinfo.ReadNeighborsV6() {
		e := e
		if err := s.observe(&ServiceMsg{ARPEntry: &e}); err != nil {
			return err
		}
	}
	return nil
}

func (s *session) enqueue(msg ServiceMsg) error {
	select {
	case <-s.ctx.Done():
		return errSessionDone
	default:
	}
	select {
	case s.sendQ <- msg:
		return nil
	default:
	}
	t := time.NewTimer(writeTimeout)
	defer t.Stop()
	select {
	case s.sendQ <- msg:
		return nil
	case <-s.ctx.Done():
		return errSessionDone
	case <-t.C:
		s.drop(errSlowClient)
		return errSlowClient
	}
}

// readCmd reads one newline-delimited JSON command, rejecting any message
// larger than MaxMessageSize.
func (s *session) readCmd() (ServiceCmd, error) {
	var cmd ServiceCmd
	var buf []byte
	for {
		line, err := s.br.ReadSlice('\n')
		buf = append(buf, line...)
		if len(buf) > MaxMessageSize {
			return cmd, errMsgTooLarge
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if err != nil {
			return cmd, err
		}
		if len(bytes.TrimSpace(buf)) == 0 {
			buf = buf[:0]
			continue
		}
		if err := json.Unmarshal(buf, &cmd); err != nil {
			return cmd, err
		}
		return cmd, nil
	}
}

// run announces readiness and executes commands until the session ends.
func (s *session) run() error {
	connCtx := s.ctx
	safeSend := s.send

	// Announce readiness. Authentication has already been established by the
	// transport (TLS handshake); no additional token exchange needed.
	if err := safeSend(s.e.readyMsg()); err != nil {
		return fmt.Errorf("service ready: %w", err)
	}
	// PTR resolver goroutine starts immediately and lives for the connection.
	_ = safeSend(ServiceMsg{WorkerStatus: &WorkerStatus{Name: "PTR Resolver", Running: true}})

	// ptrQueue receives IPs that need background PTR (reverse-DNS) resolution.
	// Buffered to absorb a full /24 without blocking the scan streamer.
	ptrQueue := make(chan string, 256)
	ptrSeen := make(map[string]bool)
	var ptrMu sync.Mutex

	go func() {
		for {
			select {
			case <-connCtx.Done():
				return
			case ip, ok := <-ptrQueue:
				if !ok {
					return
				}
				ptrMu.Lock()
				already := ptrSeen[ip]
				if !already {
					ptrSeen[ip] = true
				}
				ptrMu.Unlock()
				if already {
					continue
				}
				name := reverseDNS(connCtx, net.ParseIP(ip), time.Second)
				if name != "" {
					_ = safeSend(ServiceMsg{PTRUpdate: &PTRResult{IP: ip, Hostname: name}})
				}
				// Throttle to avoid bursting the local resolver.
				select {
				case <-connCtx.Done():
					return
				case <-time.After(100 * time.Millisecond):
				}
			}
		}
	}()

	var scanCancel context.CancelFunc
	var dhcpCancel context.CancelFunc
	var l2Cancel context.CancelFunc
	var ndpCancel context.CancelFunc
	var bcastCancel context.CancelFunc
	var arpCancel context.CancelFunc
	var portScanCancel context.CancelFunc
	var traceCancel context.CancelFunc
	// Stop every background worker when the session ends.
	defer func() {
		for _, c := range []context.CancelFunc{scanCancel, dhcpCancel, l2Cancel, ndpCancel, bcastCancel, arpCancel, portScanCancel, traceCancel} {
			if c != nil {
				c()
			}
		}
	}()

	// asyncCacheOp runs fn in a goroutine and sends a CacheOpResult with opName.
	asyncCacheOp := func(opName string, fn func() error) {
		go func() {
			err := fn()
			op := &CacheOpResult{Op: opName, OK: err == nil}
			if err != nil {
				op.Err = err.Error()
			}
			_ = safeSend(ServiceMsg{CacheOp: op})
		}()
	}

	// upsertPortSvc / upsertDiscoverySvc merge into the engine registry and
	// emit the resulting SvcUpdate to this client.
	upsertPortSvc := func(ip string, ps PortService) {
		clone := s.e.upsertPortSvc(ip, ps)
		_ = safeSend(ServiceMsg{SvcUpdate: &clone})
	}
	upsertDiscoverySvc := func(ip string, svc ServiceInfo) {
		clone := s.e.upsertDiscoverySvc(ip, svc)
		_ = safeSend(ServiceMsg{SvcUpdate: &clone})
	}

	for {
		cmd, err := s.readCmd()
		if err != nil {
			if errors.Is(err, errMsgTooLarge) {
				return err
			}
			return s.endErr() // connection closed — normal shutdown
		}
		if denied := s.e.authorize(cmd.Cmd); denied != "" {
			msg := ServiceMsg{Err: denied}
			if hostChangeCmds[cmd.Cmd] {
				msg.CacheOp = &CacheOpResult{Op: cmd.Cmd, Err: denied}
			}
			_ = safeSend(msg)
			continue
		}

		switch cmd.Cmd {
		case "scan":
			// Cancel any in-progress scan before starting a new one.
			if scanCancel != nil {
				scanCancel()
			}
			if cmd.Config == nil || cmd.Target == "" {
				_ = safeSend(ServiceMsg{Err: "scan: missing target or config"})
				continue
			}
			ctx, cancel := context.WithCancel(context.Background())
			scanCancel = cancel
			scanID := cmd.ScanID
			s.cover.Store(scanCover(cmd.Config))

			// Expand the target now so we can pre-emit "queued" states for
			// every host before the scanner starts. ExpandTarget is
			// inexpensive (no I/O) and the worst-case /16 is 65535 items.
			// Failure here falls through gracefully — sc.Scan will also fail
			// and send the proper error message.
			if hosts, expandErr := ExpandTarget(cmd.Target); expandErr == nil {
				for _, ip := range hosts {
					ipStr := ip.String()
					wi := WorkItem{IP: ipStr, State: WorkQueued}
					_ = safeSend(ServiceMsg{WorkUpdate: &wi, ScanID: scanID})
				}
			}

			flapBase := flaps.total()
			sc := NewScanner(*cmd.Config)
			ch, err := sc.Scan(ctx, cmd.Target)
			if err != nil {
				scanCancel()
				scanCancel = nil
				_ = safeSend(ServiceMsg{Err: "scan: " + err.Error(), ScanID: scanID})
				continue
			}
			_ = safeSend(ServiceMsg{WorkerStatus: &WorkerStatus{Name: "Port Scanner", Running: true}})
			// Stream results in a goroutine so the command loop stays responsive.
			go func() {
				for r := range ch {
					rCopy := r
					ipStr := rCopy.IP.String()
					// Derive work-item state from result shape:
					//   Partial:true  → host is alive; deep probe still in progress
					//   Partial:false, Alive:true  → probe complete
					//   Partial:false, Alive:false → host did not respond
					var wiState WorkItemState
					switch {
					case rCopy.Partial && rCopy.Alive:
						wiState = WorkRunning
					case !rCopy.Partial && rCopy.Alive:
						wiState = WorkDone
					default:
						wiState = WorkDead
					}
					wi := WorkItem{IP: ipStr, State: wiState}
					msg := ServiceMsg{Result: &rCopy, WorkUpdate: &wi, ScanID: scanID}
					if wiState == WorkDead {
						// An address with no sign of life is not a host: close
						// its queue entry but emit no result for it.
						msg.Result = nil
					}
					if werr := safeSend(msg); werr != nil {
						return
					}
					if wiState == WorkDead {
						continue
					}
					// Upsert each discovered PortService into the session registry.
					for _, ps := range rCopy.PortServices {
						upsertPortSvc(ipStr, ps)
					}
					// Queue hosts without hostnames for background PTR resolution.
					if rCopy.Hostname == "" && rCopy.IP != nil {
						select {
						case ptrQueue <- ipStr:
						default: // queue full; skip rather than block
						}
					}
				}
				flaps.observe(netinfo.ReadInterfaces())
				atomic.StoreInt64(&sc.Stats.IfaceFlaps, int64(flaps.total()-flapBase))
				_ = safeSend(ServiceMsg{Done: true, Stats: &sc.Stats, ScanID: scanID})
				_ = safeSend(ServiceMsg{WorkerStatus: &WorkerStatus{Name: "Port Scanner", Running: false}})
			}()

		case "stop":
			if scanCancel != nil {
				scanCancel()
				scanCancel = nil
			}

		case "port-scan":
			if cmd.PortScan == nil || cmd.Target == "" {
				_ = safeSend(ServiceMsg{Err: "port-scan: missing target or spec"})
				continue
			}
			// Cancel any in-progress port scan first.
			if portScanCancel != nil {
				portScanCancel()
				portScanCancel = nil
			}
			ip := net.ParseIP(normalizeIP(cmd.Target))
			if ip == nil {
				_ = safeSend(ServiceMsg{Err: "port-scan: invalid IP: " + cmd.Target})
				continue
			}
			spec := *cmd.PortScan
			var ports []int
			switch spec.Mode {
			case "specific":
				ports = spec.Ports
			case "all":
				ports = allPortsRange()
			default: // "default"
				ports = DefaultConfig().Ports
			}
			if len(ports) == 0 {
				_ = safeSend(ServiceMsg{Err: "port-scan: no ports to scan"})
				continue
			}
			ctx, cancel := context.WithCancel(connCtx)
			portScanCancel = cancel
			runID := spec.RunID
			total := len(ports)
			throttle := resolveThrottle(spec.ThrottlePreset)
			go func() {
				defer cancel()
				// Signal to the worker-queue dialog that the port scanner is active.
				_ = safeSend(ServiceMsg{WorkerStatus: &WorkerStatus{Name: "Port Scanner", Running: true, Detail: ip.String()}})
				defer func() {
					_ = safeSend(ServiceMsg{WorkerStatus: &WorkerStatus{Name: "Port Scanner", Running: false}})
				}()
				var scanned int64
				// Periodic progress ticker — fires every 250 ms.
				done := make(chan struct{})
				defer close(done)
				tick := time.NewTicker(250 * time.Millisecond)
				defer tick.Stop()
				go func() {
					for {
						select {
						case <-tick.C:
							n := atomic.LoadInt64(&scanned)
							_ = safeSend(ServiceMsg{PortScanProgress: &PortScanProgress{
								RunID:   runID,
								Scanned: int(n),
								Total:   total,
							}})
						case <-done:
							return
						}
					}
				}()
				ipStr := ip.String()
				var probeHostOnce int32 // 0 = not yet emitted; 1 = emitted
				ScanPortsStreaming(ctx, ip, ports, DefaultConfig().Timeout, nil, throttle.MaxPortConcurrency, func(port int, open bool) {
					atomic.AddInt64(&scanned, 1)
					if !open {
						return // only stream open ports
					}
					// Register the open port in the session service registry so the
					// Services tab reflects all ports found by the port scanner.
					upsertPortSvc(ipStr, PortService{
						Port:       port,
						Name:       WellKnownPortName(port),
						Confidence: 30, // port-open only; no banner grabbed
					})
					// On the first open port, announce the host to the Hosts tab
					// and queue the IP for background PTR resolution.
					if atomic.CompareAndSwapInt32(&probeHostOnce, 0, 1) {
						_ = safeSend(ServiceMsg{ProbeHost: &ProbeHostResult{IP: ipStr}})
						select {
						case ptrQueue <- ipStr:
						default: // queue full; skip rather than block
						}
					}
					_ = safeSend(ServiceMsg{PortScanEntry: &PortScanEntry{
						RunID: runID,
						Port:  port,
						Open:  true,
					}})
				})
				_ = safeSend(ServiceMsg{
					PortScanDone:  true,
					PortScanEntry: &PortScanEntry{RunID: runID, Total: total},
				})
			}()

		case "port-scan-stop":
			if portScanCancel != nil {
				portScanCancel()
				portScanCancel = nil
			}

		case "traceroute":
			ip := net.ParseIP(normalizeIP(cmd.Target))
			if ip == nil {
				_ = safeSend(ServiceMsg{Err: "traceroute: need an IP address target, got: " + cmd.Target})
				continue
			}
			if traceCancel != nil {
				traceCancel()
			}
			var spec TraceSpec
			if cmd.Trace != nil {
				spec = *cmd.Trace
			}
			ctx, cancel := context.WithCancel(connCtx)
			traceCancel = cancel
			go func() {
				defer cancel()
				_ = safeSend(ServiceMsg{WorkerStatus: &WorkerStatus{Name: "Traceroute", Running: true, Detail: ip.String()}})
				defer func() {
					_ = safeSend(ServiceMsg{WorkerStatus: &WorkerStatus{Name: "Traceroute", Running: false}})
				}()
				Trace(ctx, ip, spec, newTraceProber(), func(h TraceHop) {
					_ = safeSend(ServiceMsg{TraceHop: &h})
				})
			}()

		case "traceroute-stop":
			if traceCancel != nil {
				traceCancel()
				traceCancel = nil
			}

		case "probe":
			if cmd.Probe == nil || cmd.Target == "" {
				_ = safeSend(ServiceMsg{Err: "probe: missing target or spec"})
				continue
			}
			spec := *cmd.Probe
			target := cmd.Target
			proxy := cmd.SOCKSProxy

			if spec.ExtProbeID != "" {
				// Deep probe: streaming ProbeEvent path.
				runID := spec.RunID
				port := spec.Port
				go func() {
					dp, ok := DeepProbeByID(spec.ExtProbeID)
					if !ok {
						_ = safeSend(ServiceMsg{ProbeEvent: &ProbeEvent{
							RunID: runID,
							Err:   "unknown probe: " + spec.ExtProbeID,
							Done:  true,
						}})
						return
					}
					if port == 0 {
						port = dp.DefaultPort
					}

					// Resolve target to a concrete IP address. If the caller supplied
					// a hostname (e.g. "smtp.gmail.com"), resolve it to the first
					// address before probing so the service registry key is always an
					// IP and PTR/host enrichment works correctly.
					probeIP := normalizeIP(target)
					if net.ParseIP(target) == nil {
						// target is a hostname — resolve to first address.
						addrs, rErr := net.DefaultResolver.LookupHost(context.Background(), target)
						if rErr != nil || len(addrs) == 0 {
							_ = safeSend(ServiceMsg{ProbeEvent: &ProbeEvent{
								RunID: runID,
								Err: "cannot resolve " + target + ": " + func() string {
									if rErr != nil {
										return rErr.Error()
									}
									return "no addresses"
								}(),
								Done: true,
							}})
							return
						}
						probeIP = normalizeIP(addrs[0])
						_ = safeSend(ServiceMsg{ProbeEvent: &ProbeEvent{
							RunID: runID,
							Text:  "Resolved " + target + " → " + probeIP,
						}})
					}

					dial, _ := MakeDialFunc(proxy)
					emit := func(line string) {
						_ = safeSend(ServiceMsg{ProbeEvent: &ProbeEvent{RunID: runID, Text: line}})
					}
					obs, err := dp.Run(context.Background(), probeIP, port, dial, emit)
					// Merge observations into the session service registry,
					// then notify the GUI to ensure the host appears in the Hosts tab.
					if len(obs) > 0 && port > 0 {
						clone := s.e.mergeProbeObs(probeIP, port, dp.ServiceName, obs)
						_ = safeSend(ServiceMsg{SvcUpdate: &clone})

						// Tell the GUI to add this IP to the Hosts tab.
						svcNameForProto := dp.ServiceName
						if svcNameForProto == "" {
							svcNameForProto = dp.Name
						}
						_ = safeSend(ServiceMsg{ProbeHost: &ProbeHostResult{
							IP:       probeIP,
							Port:     port,
							Protocol: svcNameForProto,
						}})
						// Queue for PTR resolution so the host gets a hostname.
						select {
						case ptrQueue <- probeIP:
						default:
						}
					}
					errStr := ""
					if err != nil {
						errStr = err.Error()
					}
					_ = safeSend(ServiceMsg{ProbeEvent: &ProbeEvent{RunID: runID, Done: true, Err: errStr}})
				}()
			} else {
				// Simple probe: single ProbeResult (legacy banner-grab path).
				go func() {
					dial, _ := MakeDialFunc(proxy)
					result := RunProbe(context.Background(), target, spec, 3*time.Second, dial)
					result.IP = target
					_ = safeSend(ServiceMsg{ProbeResult: &result})
				}()
			}

		case "dhcp-start":
			if dhcpCancel != nil {
				break // already running
			}
			if !netinfo.IsElevated() {
				_ = safeSend(ServiceMsg{Err: "dhcp-start: requires elevation"})
				continue
			}
			ctx, cancel := context.WithCancel(context.Background())
			dhcpCancel = cancel
			ch := make(chan netinfo.DHCPEvent, 64)
			if err := netinfo.ListenDHCP(ctx, ch); err != nil {
				dhcpCancel()
				dhcpCancel = nil
				_ = safeSend(ServiceMsg{Err: "dhcp-start: " + err.Error()})
				continue
			}
			_ = safeSend(ServiceMsg{WorkerStatus: &WorkerStatus{Name: "DHCP Capture", Running: true}})
			go func() {
				for evt := range ch {
					e := evt
					if werr := safeSend(ServiceMsg{DHCP: &e}); werr != nil {
						return
					}
					go s.confirmLease(ctx, e)
				}
			}()

		case "dhcp-stop":
			if dhcpCancel != nil {
				dhcpCancel()
				dhcpCancel = nil
				_ = safeSend(ServiceMsg{WorkerStatus: &WorkerStatus{Name: "DHCP Capture", Running: false}})
			}

		case "dhcp-test":
			// Runs in a goroutine: offers are collected for a few seconds.
			go func() {
				var err error = errors.New("requires elevation")
				if netinfo.IsElevated() {
					err = netinfo.TestDHCP(context.Background(), func(ev netinfo.DHCPEvent) {
						_ = safeSend(ServiceMsg{DHCPServer: &ev})
					})
				}
				if err != nil {
					_ = safeSend(ServiceMsg{Err: "dhcp-test: " + strings.TrimPrefix(err.Error(), "dhcp test: ")})
				}
				_ = safeSend(ServiceMsg{DHCPTestDone: true})
			}()

		case "l2disc-start":
			if l2Cancel != nil {
				break // already running
			}
			if !netinfo.IsElevated() {
				_ = safeSend(ServiceMsg{Err: "l2disc-start: requires elevation"})
				continue
			}
			ctx, cancel := context.WithCancel(context.Background())
			l2Cancel = cancel
			ch := make(chan netinfo.L2DiscEvent, 64)
			if err := netinfo.ListenL2Disc(ctx, ch); err != nil {
				l2Cancel()
				l2Cancel = nil
				_ = safeSend(ServiceMsg{Err: "l2disc-start: " + err.Error()})
				continue
			}
			_ = safeSend(ServiceMsg{WorkerStatus: &WorkerStatus{Name: "LLDP/CDP Capture", Running: true}})
			go func() {
				for evt := range ch {
					e := evt
					if werr := safeSend(ServiceMsg{L2Disc: &e}); werr != nil {
						return
					}
				}
			}()

		case "l2disc-stop":
			if l2Cancel != nil {
				l2Cancel()
				l2Cancel = nil
				_ = safeSend(ServiceMsg{WorkerStatus: &WorkerStatus{Name: "LLDP/CDP Capture", Running: false}})
			}

		case "ndp-start":
			if ndpCancel != nil {
				break // already running
			}
			if !netinfo.IsElevated() {
				_ = safeSend(ServiceMsg{Err: "ndp-start: requires elevation"})
				continue
			}
			ctx, cancel := context.WithCancel(context.Background())
			ndpCancel = cancel
			ch := make(chan netinfo.NDPEvent, 64)
			if err := netinfo.ListenNDP(ctx, ch); err != nil {
				ndpCancel()
				ndpCancel = nil
				_ = safeSend(ServiceMsg{Err: "ndp-start: " + err.Error()})
				continue
			}
			_ = safeSend(ServiceMsg{WorkerStatus: &WorkerStatus{Name: "NDP Capture", Running: true}})
			go func() {
				for evt := range ch {
					e := evt
					if werr := safeSend(ServiceMsg{NDP: &e}); werr != nil {
						return
					}
				}
			}()

		case "ndp-stop":
			if ndpCancel != nil {
				ndpCancel()
				ndpCancel = nil
				_ = safeSend(ServiceMsg{WorkerStatus: &WorkerStatus{Name: "NDP Capture", Running: false}})
			}

		case "bcast-start":
			if bcastCancel != nil {
				break // already running
			}
			bl := 3 * time.Second
			if cmd.BcastListen != "" {
				if d, err := time.ParseDuration(cmd.BcastListen); err == nil && d > 0 {
					bl = d
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			bcastCancel = cancel
			go func() {
				probeErr := ProbeListenerSupport()
				errStr := ""
				if probeErr != nil {
					errStr = probeErr.Error()
				}
				_ = safeSend(ServiceMsg{BcastReady: true, BcastErr: errStr})
				if probeErr != nil {
					return
				}
				_ = safeSend(ServiceMsg{WorkerStatus: &WorkerStatus{Name: "Broadcast Listener", Running: true}})
				ListenBroadcast(ctx, bl, func(ip string, svc ServiceInfo) {
					svcCopy := svc
					_ = safeSend(ServiceMsg{BcastSvc: &svcCopy, BcastIP: ip})
					// Merge into the session service registry.
					upsertDiscoverySvc(ip, svcCopy)
					// Queue IP for background PTR lookup so discovery-only hosts
					// get a DNS hostname without requiring a full scan.
					select {
					case ptrQueue <- ip:
					default:
					}

					// Resolve into a display-ready view (see discovery.go) so
					// every interface gets identical naming/grouping instead of
					// reimplementing it — SSDP/WSD aggregate per IP across
					// repeated announcements, mDNS resolves per-record.
					switch svcCopy.Source {
					case "mdns":
						view := BuildMDNSView(ip, svcCopy)
						_ = safeSend(ServiceMsg{MDNSView: &view})
					case "ssdp":
						viewCopy := s.e.ssdpView(ip, svcCopy)
						_ = safeSend(ServiceMsg{SSDPView: &viewCopy})
					case "wsd":
						viewCopy := s.e.wsdView(ip, svcCopy)
						_ = safeSend(ServiceMsg{WSDView: &viewCopy})
					}
				})
				_ = safeSend(ServiceMsg{WorkerStatus: &WorkerStatus{Name: "Broadcast Listener", Running: false}})
			}()

		case "bcast-stop":
			if bcastCancel != nil {
				bcastCancel()
				bcastCancel = nil
			}

		case "arp-start":
			if arpCancel != nil {
				break // already running
			}
			ctx, cancel := context.WithCancel(context.Background())
			arpCancel = cancel
			_ = safeSend(ServiceMsg{WorkerStatus: &WorkerStatus{Name: "ARP Poll", Running: true}})
			go func() {
				t := time.NewTicker(5 * time.Second)
				defer t.Stop()
				for {
					select {
					case <-ctx.Done():
						return
					case <-t.C:
						for ip, mac := range netinfo.ReadARPTable() {
							entry := &netinfo.ARPResult{IP: ip, MAC: mac.String()}
							if werr := safeSend(ServiceMsg{ARPEntry: entry}); werr != nil {
								return
							}
						}
						if s.observeNeighborsV6() != nil {
							return
						}
					}
				}
			}()

		case "arp-stop":
			if arpCancel != nil {
				arpCancel()
				arpCancel = nil
				_ = safeSend(ServiceMsg{WorkerStatus: &WorkerStatus{Name: "ARP Poll", Running: false}})
			}

		case "arp-snapshot":
			_ = s.observeNeighborsV6()
			// One-shot: stream the full ARP table and signal completion.
			if werr := streamSnapshot(safeSend, netinfo.ReadARPTableFull(), func(e netinfo.ARPResult) ServiceMsg {
				return ServiceMsg{ARPEntry: &e, ARPSnapshot: true}
			}, ServiceMsg{ARPSnapDone: true}); werr != nil {
				return werr
			}

		case "arp-delete":
			if cmd.Target == "" {
				continue
			}
			target := cmd.Target
			asyncCacheOp("arp-delete", func() error { return netinfo.DeleteARPEntry(target) })

		case "arp-clear":
			asyncCacheOp("arp-clear", func() error { return netinfo.FlushARPCache(0) })

		case "arp-ping":
			// Send ICMP echo requests to every host in the target range to warm
			// the OS ARP cache before a scan. Runs in a goroutine; completion is
			// signalled via WorkerStatus (done) and CacheOpResult (arp-ping OK).
			if cmd.Target == "" {
				_ = safeSend(ServiceMsg{Err: "arp-ping: missing target"})
				continue
			}
			target := cmd.Target
			_ = safeSend(ServiceMsg{WorkerStatus: &WorkerStatus{Name: "ARP Ping", Running: true}})
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				defer cancel()
				PingSweep(ctx, target, time.Second)
				_ = safeSend(ServiceMsg{WorkerStatus: &WorkerStatus{Name: "ARP Ping", Running: false}})
				_ = safeSend(ServiceMsg{CacheOp: &CacheOpResult{Op: "arp-ping", OK: true}})
			}()

		case "dns-snapshot":
			// One-shot: stream the full DNS resolver cache and signal completion.
			if werr := streamSnapshot(safeSend, netinfo.ReadDNSCache(), func(e netinfo.DNSCacheEntry) ServiceMsg {
				return ServiceMsg{DNSEntry: &e}
			}, ServiceMsg{DNSSnapDone: true}); werr != nil {
				return werr
			}

		case "dns-delete":
			if cmd.Target == "" {
				continue
			}
			target := cmd.Target
			asyncCacheOp("dns-delete", func() error { return netinfo.DeleteDNSCacheEntry(target) })

		case "dns-clear":
			asyncCacheOp("dns-clear", func() error { return netinfo.FlushDNSCache() })

		case "route-snapshot":
			// One-shot: stream the full routing table and signal completion.
			routes := netinfo.ReadRouteTable()
			netinfo.GatewayMACs(routes, netinfo.ReadARPTableFull())
			if werr := streamSnapshot(safeSend, routes, func(e netinfo.RouteEntry) ServiceMsg {
				return ServiceMsg{RouteEntry: &e}
			}, ServiceMsg{RouteSnapDone: true}); werr != nil {
				return werr
			}

		case "route-add":
			if cmd.Target == "" {
				continue
			}
			target := cmd.Target
			asyncCacheOp("route-add", func() error { return netinfo.AddRouteEntry(target) })

		case "route-delete":
			if cmd.Target == "" {
				continue
			}
			target := cmd.Target
			asyncCacheOp("route-delete", func() error { return netinfo.DeleteRouteEntry(target) })

		case "socket-snapshot":
			// One-shot: stream all TCP/UDP sockets and signal completion.
			socks := netinfo.ReadSockets()
			netinfo.SocketScopes(socks)
			if werr := streamSnapshot(safeSend, socks, func(e netinfo.SocketEntry) ServiceMsg {
				return ServiceMsg{SocketEntry: &e}
			}, ServiceMsg{SocketSnapDone: true}); werr != nil {
				return werr
			}

		case "history":
			since := time.Time{}
			if cmd.Since > 0 {
				since = time.Unix(0, cmd.Since)
			}
			for _, ev := range s.e.events.query(since, cmd.HistoryIP, cmd.HistoryMAC) {
				ev := ev
				if werr := safeSend(ServiceMsg{Event: &ev, EventsReplay: true}); werr != nil {
					return werr
				}
			}
			if werr := safeSend(ServiceMsg{EventsDone: true}); werr != nil {
				return werr
			}

		case "snapshot-save", "snapshot-list", "snapshot-delete", "snapshot-diff":
			if cmd.Cmd == "snapshot-diff" {
				d, err := s.e.snapshotDiff(cmd.Snapshot, cmd.SnapshotTo)
				if err != nil {
					_ = safeSend(ServiceMsg{Err: cmd.Cmd + ": " + err.Error()})
					continue
				}
				if werr := safeSend(ServiceMsg{SnapshotDiff: &d}); werr != nil {
					return werr
				}
				continue
			}
			var err error
			switch cmd.Cmd {
			case "snapshot-save":
				_, err = s.e.snapshotSave(cmd.Snapshot, time.Now())
			case "snapshot-delete":
				err = s.e.snapshotDelete(cmd.Snapshot)
			}
			if err != nil {
				_ = safeSend(ServiceMsg{Err: cmd.Cmd + ": " + err.Error()})
				continue
			}
			if werr := safeSend(ServiceMsg{Snapshots: &SnapshotList{Snapshots: s.e.snapshotList()}}); werr != nil {
				return werr
			}

		case "host-merge", "host-move", "host-clear-override":
			recs, err := s.e.hostEdit(cmd)
			if err != nil {
				_ = safeSend(ServiceMsg{Err: cmd.Cmd + ": " + err.Error()})
				continue
			}
			for _, r := range recs {
				r := r
				if werr := safeSend(ServiceMsg{HostRec: &r}); werr != nil {
					return werr
				}
			}
			if ev, ok := hostEditEvent(cmd, recs, time.Now()); ok {
				ev = s.e.events.add(ev)
				if werr := safeSend(ServiceMsg{Event: &ev}); werr != nil {
					return werr
				}
			}
			s.e.saveHistory()

		case "hosts-snapshot":
			// One-shot: stream all hosts-file entries and signal completion.
			if werr := streamSnapshot(safeSend, netinfo.ReadHostsFile(), func(e netinfo.HostsEntry) ServiceMsg {
				return ServiceMsg{HostsEntry: &e}
			}, ServiceMsg{HostsSnapDone: true}); werr != nil {
				return werr
			}

		case "if-snapshot":
			// One-shot: stream all local network interfaces and signal completion.
			ifs := netinfo.ReadInterfaces()
			flaps.observe(ifs)
			for i := range ifs {
				ifs[i].Flaps = flaps.count(ifs[i].Name)
			}
			if werr := streamSnapshot(safeSend, ifs, func(e netinfo.InterfaceEntry) ServiceMsg {
				return ServiceMsg{IfEntry: &e}
			}, ServiceMsg{IfSnapDone: true}); werr != nil {
				return werr
			}

		case "hardening-snapshot":
			if werr := streamSnapshot(safeSend, netinfo.HardeningChecks(), func(e netinfo.HardeningCheck) ServiceMsg {
				return ServiceMsg{HardeningEntry: &e}
			}, ServiceMsg{HardeningSnapDone: true}); werr != nil {
				return werr
			}

		case "eventlog-snapshot":
			// One-shot: stream Windows Event Log network entries (last 24 h) and signal completion.
			// Runs in a goroutine because the Security log query can be slow.
			go func() {
				_ = streamSnapshot(safeSend, netinfo.ReadNetworkEventLog(24), func(e netinfo.EventLogEntry) ServiceMsg {
					return ServiceMsg{EventLogEntry: &e}
				}, ServiceMsg{EventLogSnapDone: true})
			}()

		case "wake":
			// Send a Wake-on-LAN magic packet to the given MAC / broadcast address.
			if cmd.WolMAC == "" {
				_ = safeSend(ServiceMsg{Err: "wake: missing MAC address"})
				continue
			}
			mac := cmd.WolMAC
			bcast := cmd.WolBroadcast
			go func() {
				parsed, err := net.ParseMAC(mac)
				if err != nil {
					_ = safeSend(ServiceMsg{WolResult: &WolResult{MAC: mac, Err: "invalid MAC: " + err.Error()}})
					return
				}
				if bcast == "" {
					bcast = "255.255.255.255"
				}
				err = SendWakeOnLAN(parsed, bcast)
				errStr := ""
				if err != nil {
					errStr = err.Error()
				}
				_ = safeSend(ServiceMsg{WolResult: &WolResult{MAC: mac, Err: errStr}})
			}()

		case "hosts-add":
			if cmd.HostsAdd == nil {
				continue
			}
			ha := cmd.HostsAdd
			asyncCacheOp("hosts-add", func() error { return netinfo.AddHostsEntry(ha.IP, ha.Hostnames) })

		case "hosts-delete":
			if cmd.Target == "" {
				continue
			}
			target := cmd.Target
			asyncCacheOp("hosts-delete", func() error { return netinfo.DeleteHostsEntry(target) })

		case "netbios":
			if cmd.Target == "" {
				continue
			}
			target := cmd.Target
			go func() {
				parsed := net.ParseIP(target)
				if parsed == nil {
					return
				}
				name := ProbeNetBIOS(parsed, 2*time.Second)
				if name == "" {
					return
				}
				_ = safeSend(ServiceMsg{Netbios: &NetBIOSMsg{IP: target, Name: name}})
			}()

		case "proxy-test":
			if cmd.SOCKSProxy == "" {
				continue
			}
			proxy := cmd.SOCKSProxy
			go func() {
				conn, err := net.DialTimeout("tcp", proxy, 5*time.Second)
				if err != nil {
					_ = safeSend(ServiceMsg{ProxyErr: err.Error()})
					return
				}
				defer conn.Close()
				// Perform SOCKS5 greeting to verify the proxy actually speaks SOCKS5,
				// not just any TCP listener (e.g. SSH, HTTP).
				conn.SetDeadline(time.Now().Add(5 * time.Second)) //nolint:errcheck
				if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
					_ = safeSend(ServiceMsg{ProxyErr: "SOCKS5 handshake write: " + err.Error()})
					return
				}
				resp := make([]byte, 2)
				if _, err := io.ReadFull(conn, resp); err != nil {
					_ = safeSend(ServiceMsg{ProxyErr: "SOCKS5 handshake read: " + err.Error()})
					return
				}
				if resp[0] != 0x05 {
					_ = safeSend(ServiceMsg{ProxyErr: fmt.Sprintf("not a SOCKS5 server (got 0x%02X 0x%02X)", resp[0], resp[1])})
					return
				}
				_ = safeSend(ServiceMsg{ProxyOK: true})
			}()

		case "oui-update":
			dir := s.e.ouiDir(cmd.DataDir)
			go func() {
				_, err := DownloadOUIDB(dir)
				if err != nil {
					_ = safeSend(ServiceMsg{OUIErr: err.Error()})
					return
				}
				_ = safeSend(ServiceMsg{OUIComplete: true})
			}()

		case "resolve":
			if cmd.Target == "" {
				continue
			}
			target := cmd.Target
			go func() {
				addrs, err := net.DefaultResolver.LookupHost(context.Background(), target)
				if err != nil {
					_ = safeSend(ServiceMsg{ResolveResult: &ResolveResult{Hostname: target, Err: err.Error()}})
					return
				}
				// For each resolved IP, perform a PTR lookup. The A record
				// hostname and the PTR records are independent: a round-robin A
				// record can map to many IPs, each with a completely different
				// PTR. We must not assume they are the same.
				ptrNames := make(map[string]string, len(addrs))
				var mu sync.Mutex
				var wg sync.WaitGroup
				for _, addr := range addrs {
					wg.Add(1)
					go func(ip string) {
						defer wg.Done()
						ptrs, ptrErr := net.DefaultResolver.LookupAddr(context.Background(), ip)
						if ptrErr == nil && len(ptrs) > 0 {
							name := ptrs[0]
							// PTR records include a trailing dot; strip it.
							if len(name) > 0 && name[len(name)-1] == '.' {
								name = name[:len(name)-1]
							}
							mu.Lock()
							ptrNames[ip] = name
							mu.Unlock()
						}
					}(addr)
				}
				wg.Wait()
				_ = safeSend(ServiceMsg{ResolveResult: &ResolveResult{Hostname: target, IPs: addrs, PTRNames: ptrNames}})
			}()

		case "shutdown":
			return nil

		default:
			_ = safeSend(ServiceMsg{Err: "unknown command: " + cmd.Cmd})
		}
	}
}
