package scan

import (
	"context"
	"net"
	"testing"
	"time"
)

type fakeHop struct {
	ip  string
	rtt time.Duration
}

// fakeProber answers TTL n from hops[n-1]; the last hop is the destination.
func fakeProber(hops []fakeHop) traceProber {
	return func(_ context.Context, _ net.IP, ttl int, _ time.Duration) (net.IP, time.Duration, bool, error) {
		if ttl > len(hops) {
			return nil, 0, false, nil
		}
		h := hops[ttl-1]
		if h.ip == "" {
			return nil, 0, false, nil
		}
		return net.ParseIP(h.ip), h.rtt, ttl == len(hops), nil
	}
}

func runTrace(hops []fakeHop) []TraceHop {
	var out []TraceHop
	Trace(context.Background(), net.ParseIP("203.0.113.9"), TraceSpec{Probes: 2}, fakeProber(hops), func(h TraceHop) { out = append(out, h) })
	return out
}

func hasFlag(h TraceHop, f string) bool { return containsStr(h.Flags, f) }

func TestTraceStopsAtDestination(t *testing.T) {
	ms := time.Millisecond
	got := runTrace([]fakeHop{{"192.0.2.1", 1 * ms}, {"198.51.100.1", 10 * ms}, {"203.0.113.9", 12 * ms}})
	if len(got) != 4 || !got[2].Reached || !got[3].Done {
		t.Fatalf("want 3 hops + done with hop 3 reached, got %+v", got)
	}
	if got[1].DeltaMs != 9 || got[1].Sent != 2 || got[1].Got != 2 {
		t.Errorf("hop 2 delta/counts wrong: %+v", got[1])
	}
}

func TestTraceTimeoutHop(t *testing.T) {
	ms := time.Millisecond
	got := runTrace([]fakeHop{{"192.0.2.1", ms}, {"", 0}, {"203.0.113.9", 5 * ms}})
	if !hasFlag(got[1], TraceFlagTimeout) || got[1].Addr != "" {
		t.Errorf("hop 2 should be a timeout: %+v", got[1])
	}
	if got[2].DeltaMs != 4 {
		t.Errorf("delta must skip the silent hop, got %v", got[2].DeltaMs)
	}
}

func TestTraceRTTInversion(t *testing.T) {
	ms := time.Millisecond
	got := runTrace([]fakeHop{{"192.0.2.1", 80 * ms}, {"198.51.100.1", 30 * ms}, {"203.0.113.9", 31 * ms}})
	if !hasFlag(got[1], TraceFlagInversion) {
		t.Errorf("a 50 ms drop must be flagged: %+v", got[1])
	}
	if hasFlag(got[2], TraceFlagInversion) {
		t.Errorf("a 1 ms rise must not be flagged: %+v", got[2])
	}
}

func TestTracePrivateReentry(t *testing.T) {
	ms := time.Millisecond
	got := runTrace([]fakeHop{{"10.0.0.1", ms}, {"198.51.100.1", 5 * ms}, {"10.9.9.9", 6 * ms}, {"203.0.113.9", 7 * ms}})
	if hasFlag(got[0], TraceFlagReentry) || hasFlag(got[1], TraceFlagReentry) {
		t.Errorf("only the return to private space is flagged: %+v", got)
	}
	if !hasFlag(got[2], TraceFlagReentry) {
		t.Errorf("hop 3 re-enters private space: %+v", got[2])
	}
}

func TestServiceTracerouteRejectsBadTarget(t *testing.T) {
	ts := startTestService(t)
	ts.handshake()
	for _, target := range []string{"", "not-an-ip", "2001:db8::1"} {
		ts.send(ServiceCmd{Cmd: "traceroute", Target: target})
		m := ts.recvUntil(func(m ServiceMsg) bool { return m.Err != "" })
		if m.TraceHop != nil {
			t.Errorf("%q: unexpected hop %+v", target, m.TraceHop)
		}
	}
}

func TestServiceTracerouteStreamsToDone(t *testing.T) {
	ts := startTestService(t)
	ts.handshake()
	ts.send(ServiceCmd{Cmd: "traceroute", Target: "127.0.0.1", Trace: &TraceSpec{RunID: 7, Probes: 1, TimeoutMs: 500, MaxHops: 3}})
	var hops int
	m := ts.recvUntil(func(m ServiceMsg) bool {
		if m.TraceHop != nil && !m.TraceHop.Done {
			hops++
		}
		return m.TraceHop != nil && m.TraceHop.Done
	})
	if m.TraceHop.RunID != 7 {
		t.Errorf("RunID = %d, want 7", m.TraceHop.RunID)
	}
	if m.TraceHop.Err != "" {
		t.Skipf("no ICMP access here: %s", m.TraceHop.Err)
	}
	if hops != 1 {
		t.Errorf("loopback answers at the first hop, got %d hops", hops)
	}
}

func TestTraceFatalError(t *testing.T) {
	var out []TraceHop
	p := func(context.Context, net.IP, int, time.Duration) (net.IP, time.Duration, bool, error) {
		return nil, 0, false, ErrTracePrivilege
	}
	Trace(context.Background(), net.ParseIP("203.0.113.9"), TraceSpec{}, p, func(h TraceHop) { out = append(out, h) })
	if len(out) != 1 || !out[0].Done || out[0].Err == "" {
		t.Fatalf("want one Done message carrying the error, got %+v", out)
	}
}
