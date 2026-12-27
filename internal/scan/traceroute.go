package scan

import (
	"context"
	"errors"
	"net"
	"time"
)

// TraceSpec describes a "traceroute" command.
type TraceSpec struct {
	RunID     uint64 `json:"run_id,omitempty"`
	MaxHops   int    `json:"max_hops,omitempty"`   // default 30
	Probes    int    `json:"probes,omitempty"`     // probes per hop, default 3
	TimeoutMs int    `json:"timeout_ms,omitempty"` // per probe, default 1500
}

// Trace anomaly flags carried in TraceHop.Flags.
const (
	TraceFlagTimeout   = "timeout"   // no probe at this hop was answered
	TraceFlagInversion = "inversion" // faster than the previous responding hop by more than traceInversionMs
	TraceFlagReentry   = "reentry"   // private address after a public hop: the path left and re-entered private space
)

const traceInversionMs = 20

// TraceHop is one hop of a "traceroute" stream. The final message has Done set.
type TraceHop struct {
	RunID uint64 `json:"run_id,omitempty"`
	TTL   int    `json:"ttl,omitempty"`
	// Addr is the first responder at this TTL; Others lists any different
	// responders seen on the remaining probes (load-balanced paths).
	Addr   string   `json:"addr,omitempty"`
	Name   string   `json:"name,omitempty"`
	Others []string `json:"others,omitempty"`
	// Sent and Got count the probes sent and answered; the RTT figures are
	// milliseconds over the answered ones. DeltaMs is AvgMs minus the previous
	// responding hop's AvgMs.
	Sent    int      `json:"sent,omitempty"`
	Got     int      `json:"got,omitempty"`
	MinMs   float64  `json:"min_ms,omitempty"`
	AvgMs   float64  `json:"avg_ms,omitempty"`
	MaxMs   float64  `json:"max_ms,omitempty"`
	DeltaMs float64  `json:"delta_ms,omitempty"`
	Flags   []string `json:"flags,omitempty"`
	// Reached is set when the destination (or an ICMP unreachable from it) answered.
	Reached bool `json:"reached,omitempty"`
	// Done ends the stream; Err explains a stream that stopped early.
	Done bool   `json:"done,omitempty"`
	Err  string `json:"err,omitempty"`
}

// ErrTracePrivilege means this process may not send TTL-limited probes.
var ErrTracePrivilege = errors.New("traceroute needs raw-socket privilege (run as root or Administrator)")

var errTraceIPv4Only = errors.New("traceroute to IPv6 targets is not supported on this platform")

// traceProber sends one TTL-limited echo probe. from is nil when nothing
// answered within timeout. reached means dst itself, or an ICMP unreachable,
// answered. A non-nil err is fatal for the whole trace.
type traceProber func(ctx context.Context, dst net.IP, ttl int, timeout time.Duration) (from net.IP, rtt time.Duration, reached bool, err error)

// traceTracker annotates hops as they arrive, in TTL order.
type traceTracker struct {
	prevAvg   float64
	havePrev  bool
	sawPublic bool
	sawPriv   bool
}

func isTracePrivate(ip net.IP) bool {
	if ip4 := ip.To4(); ip4 != nil && ip4[0] == 100 && ip4[1]&0xc0 == 64 {
		return true // 100.64.0.0/10 shared address space
	}
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()
}

// annotate fills DeltaMs and Flags of h.
func (t *traceTracker) annotate(h *TraceHop) {
	if h.Got == 0 {
		h.Flags = append(h.Flags, TraceFlagTimeout)
		return
	}
	if t.havePrev {
		h.DeltaMs = h.AvgMs - t.prevAvg
		if -h.DeltaMs > traceInversionMs {
			h.Flags = append(h.Flags, TraceFlagInversion)
		}
	}
	t.prevAvg, t.havePrev = h.AvgMs, true
	if ip := net.ParseIP(h.Addr); ip != nil {
		if isTracePrivate(ip) {
			if t.sawPriv && t.sawPublic {
				h.Flags = append(h.Flags, TraceFlagReentry)
			}
			t.sawPriv = true
		} else if t.sawPriv {
			t.sawPublic = true
		}
	}
}

// Trace probes dst with rising TTLs and emits one TraceHop per TTL, then a
// final Done message. It returns when dst answers, MaxHops is reached, ctx is
// cancelled or the prober fails.
func Trace(ctx context.Context, dst net.IP, spec TraceSpec, probe traceProber, emit func(TraceHop)) {
	if spec.MaxHops <= 0 || spec.MaxHops > 64 {
		spec.MaxHops = 30
	}
	if spec.Probes <= 0 || spec.Probes > 10 {
		spec.Probes = 3
	}
	timeout := time.Duration(spec.TimeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}
	var tr traceTracker
	for ttl := 1; ttl <= spec.MaxHops; ttl++ {
		h := TraceHop{RunID: spec.RunID, TTL: ttl}
		var sum, minD, maxD time.Duration
		for i := 0; i < spec.Probes; i++ {
			if ctx.Err() != nil {
				emit(TraceHop{RunID: spec.RunID, Done: true})
				return
			}
			from, rtt, reached, err := probe(ctx, dst, ttl, timeout)
			if err != nil {
				emit(TraceHop{RunID: spec.RunID, Done: true, Err: err.Error()})
				return
			}
			h.Sent++
			if from == nil {
				continue
			}
			h.Got++
			if h.Got == 1 || rtt < minD {
				minD = rtt
			}
			if rtt > maxD {
				maxD = rtt
			}
			sum += rtt
			addr := from.String()
			switch {
			case h.Addr == "":
				h.Addr = addr
			case addr != h.Addr && !containsStr(h.Others, addr):
				h.Others = append(h.Others, addr)
			}
			h.Reached = h.Reached || reached
		}
		if h.Got > 0 {
			h.MinMs = durMs(minD)
			h.MaxMs = durMs(maxD)
			h.AvgMs = durMs(sum) / float64(h.Got)
			h.Name = traceName(ctx, h.Addr)
		}
		tr.annotate(&h)
		emit(h)
		if h.Reached {
			break
		}
	}
	emit(TraceHop{RunID: spec.RunID, Done: true})
}

func durMs(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }

// traceName returns the reverse-DNS name of addr, or "" if none within one second.
func traceName(ctx context.Context, addr string) string {
	c, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	names, err := net.DefaultResolver.LookupAddr(c, addr)
	if err != nil || len(names) == 0 {
		return ""
	}
	n := names[0]
	if len(n) > 1 && n[len(n)-1] == '.' {
		n = n[:len(n)-1]
	}
	return n
}
