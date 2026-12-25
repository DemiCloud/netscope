//go:build linux

package scan

import (
	"context"
	"net"
	"os"
	"testing"
)

func TestParseRecvErrRejectsShortData(t *testing.T) {
	if _, _, ok := parseRecvErr([]byte{1, 2, 3}); ok {
		t.Fatal("garbage must not parse")
	}
}

// TestTraceLoopback traces 127.0.0.1: the destination answers at TTL 1.
func TestTraceLoopback(t *testing.T) {
	var got []TraceHop
	Trace(context.Background(), net.ParseIP("127.0.0.1"), TraceSpec{Probes: 1, TimeoutMs: 500, MaxHops: 3}, newTraceProber(), func(h TraceHop) { got = append(got, h) })
	if last := got[len(got)-1]; last.Err != "" {
		t.Skipf("no ICMP socket access here: %s", last.Err)
	}
	if len(got) < 2 || !got[0].Reached || got[0].Addr != "127.0.0.1" {
		t.Fatalf("loopback should answer at TTL 1: %+v", got)
	}
}

// TestTraceLive traces the IPv4 address in NETSCOPE_TRACE_LIVE; it is skipped
// when unset because it needs a real network.
func TestTraceLive(t *testing.T) {
	target := os.Getenv("NETSCOPE_TRACE_LIVE")
	if target == "" {
		t.Skip("set NETSCOPE_TRACE_LIVE=<ipv4> to run")
	}
	Trace(context.Background(), net.ParseIP(target), TraceSpec{Probes: 2, TimeoutMs: 1500, MaxHops: 15}, newTraceProber(), func(h TraceHop) {
		t.Logf("%+v", h)
	})
}
