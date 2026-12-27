package scan

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/demicloud/netscope/internal/netinfo"
)

// ifState is the part of an interface's configuration whose change is worth
// reporting: its addresses and its default gateway.
type ifState struct {
	Addrs   []string `json:"addrs,omitempty"`
	Gateway string   `json:"gateway,omitempty"`
}

// interfaceStates reads the configuration of the wired and wireless
// interfaces that are up. Virtual, tunnel and loopback interfaces come and go
// too often to be a useful baseline.
func interfaceStates() map[string]ifState {
	out := map[string]ifState{}
	for _, in := range netinfo.ReadInterfaces() {
		if in.State != "up" || (in.Type != "ethernet" && in.Type != "wifi") || len(in.Addrs4) == 0 {
			continue
		}
		a := append([]string(nil), in.Addrs4...)
		sort.Strings(a)
		out[in.Name] = ifState{Addrs: a, Gateway: in.Gateway4}
	}
	return out
}

// diffIfStates reports what changed between two interface baselines. An
// interface present in only one of them is not a change: unplugging a cable
// is not a misconfiguration.
func diffIfStates(old, cur map[string]ifState, now time.Time) []HostEvent {
	names := make([]string, 0, len(cur))
	for n := range cur {
		names = append(names, n)
	}
	sort.Strings(names)
	var evs []HostEvent
	for _, n := range names {
		o, ok := old[n]
		if !ok {
			continue
		}
		c := cur[n]
		if a, b := strings.Join(o.Addrs, ", "), strings.Join(c.Addrs, ", "); a != b {
			evs = append(evs, HostEvent{Time: now, Kind: EventConfigChanged, Old: a, New: b,
				Detail: "address on " + n})
		}
		if o.Gateway != c.Gateway {
			evs = append(evs, HostEvent{Time: now, Kind: EventConfigChanged, Old: o.Gateway, New: c.Gateway,
				Detail: "default gateway on " + n})
		}
	}
	return evs
}

// openHistory opens the event log and loads the persisted host table. A store
// that cannot be opened leaves the sensor running with in-memory history.
func (e *Engine) openHistory() {
	l, err := newEventLog(e.opts.HistoryDir, e.opts.HistoryRetention)
	e.events = l
	if err != nil && e.opts.Logf != nil {
		e.opts.Logf("history store %s: %v (continuing in memory)", e.opts.HistoryDir, err)
	}
	if ps, ok := loadState(e.opts.HistoryDir); ok {
		e.hosts.load(ps.Hosts, time.Now())
		e.netBase = ps.Net
	}
}

// saveHistory writes the host table and interface baseline to the store.
func (e *Engine) saveHistory() {
	if e.opts.HistoryDir == "" {
		return
	}
	e.netMu.Lock()
	base := e.netBase
	e.netMu.Unlock()
	if err := saveState(e.opts.HistoryDir, persistedState{Hosts: e.hosts.export(), Net: base}); err != nil && e.opts.Logf != nil {
		e.opts.Logf("history store: %v", err)
	}
}

// Sweep intervals for the background change detection.
var (
	sweepEvery = 2 * time.Minute
	netEvery   = time.Minute
)

// maintain runs change detection that needs no incoming evidence: probing
// silent hosts, watching the interface configuration and saving the store. It
// returns when ctx ends. emit delivers each new event to the client.
func (e *Engine) maintain(ctx context.Context, emit func(HostEvent), retire func([]string, []HostRecord)) {
	record := func(evs []HostEvent) {
		for _, ev := range evs {
			emit(e.events.add(ev))
		}
	}
	net := time.NewTicker(netEvery)
	sweep := time.NewTicker(sweepEvery)
	defer net.Stop()
	defer sweep.Stop()
	checkNet := func() {
		cur := interfaceStates()
		if len(cur) == 0 {
			return
		}
		e.netMu.Lock()
		old := e.netBase
		e.netBase = cur
		e.netMu.Unlock()
		if old != nil {
			record(diffIfStates(old, cur, time.Now()))
		}
	}
	checkNet()
	for {
		select {
		case <-ctx.Done():
			e.saveHistory()
			return
		case <-net.C:
			checkNet()
		case <-sweep.C:
			e.sweepQuiet(ctx, record)
			if gone, recs := e.hosts.retireStale(time.Now()); len(gone) > 0 {
				retire(gone, recs)
			}
			e.saveHistory()
		}
	}
}

// sweepQuiet probes the hosts that have been silent and records the result.
func (e *Engine) sweepQuiet(ctx context.Context, record func([]HostEvent)) {
	ips := e.hosts.quiet(time.Now())
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for _, ip := range ips {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			alive := hostAnswers(ctx, ip)
			if ctx.Err() != nil {
				return
			}
			record(e.hosts.probed(ip, alive, time.Now()))
		}()
	}
	wg.Wait()
}

// hostAnswers reports whether ip responds to an ICMP echo or accepts or
// refuses a TCP connection on a common port (a refusal proves it is up).
func hostAnswers(ctx context.Context, ip string) bool {
	addr := net.ParseIP(ip)
	if addr == nil {
		return true
	}
	if _, _, ok := ping(ctx, addr, time.Second); ok {
		return true
	}
	var wg sync.WaitGroup
	found := make(chan bool, 5)
	for _, p := range []int{443, 80, 22, 445, 139} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d := net.Dialer{Timeout: time.Second}
			c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(p)))
			if err == nil {
				c.Close()
			}
			found <- err == nil || strings.Contains(fmt.Sprint(err), "refused")
		}()
	}
	wg.Wait()
	close(found)
	for ok := range found {
		if ok {
			return true
		}
	}
	return false
}

// watch runs the background change detection for one session. Events found
// while no client is attached are still logged; the hub's session is the one
// that is always attached on a daemon.
func (e *Engine) watch(ctx context.Context, s *session) {
	for _, r := range e.hosts.snapshot() {
		r := r
		if s.enqueue(ServiceMsg{HostRec: &r}) != nil {
			return
		}
	}
	e.maintain(ctx, func(ev HostEvent) { _ = s.enqueue(ServiceMsg{Event: &ev}) },
		func(gone []string, recs []HostRecord) {
			_ = s.enqueue(ServiceMsg{HostRetired: gone})
			for _, r := range recs {
				r := r
				_ = s.enqueue(ServiceMsg{HostRec: &r})
			}
		})
}
