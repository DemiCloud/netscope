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

// TestTraceLoopback6 traces ::1: the destination answers at hop limit 1.
func TestTraceLoopback6(t *testing.T) {
	var got []TraceHop
	Trace(context.Background(), net.ParseIP("::1"), TraceSpec{Probes: 1, TimeoutMs: 500, MaxHops: 3}, newTraceProber(), func(h TraceHop) { got = append(got, h) })
	if last := got[len(got)-1]; last.Err != "" {
		t.Skipf("no ICMPv6 socket access here: %s", last.Err)
	}
	if len(got) < 2 || !got[0].Reached || got[0].Addr != "::1" {
		t.Fatalf("loopback should answer at hop limit 1: %+v", got)
	}
}

func TestParseRecvErr6RejectsShortData(t *testing.T) {
	if _, _, ok := parseRecvErr6([]byte{1, 2, 3}); ok {
		t.Fatal("garbage must not parse")
	}
}

func TestQuotedEcho6Matches(t *testing.T) {
	d := make([]byte, 48)
	d[6], d[40] = icmpv6Proto, 128
	d[44], d[45], d[46], d[47] = 0x12, 0x34, 0, 7
	if !quotedEcho6Matches(d, 0x1234, 7) {
		t.Fatal("matching quote rejected")
	}
	if quotedEcho6Matches(d, 0x1234, 8) || quotedEcho6Matches(d[:30], 0x1234, 7) {
		t.Fatal("mismatched or short quote accepted")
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
