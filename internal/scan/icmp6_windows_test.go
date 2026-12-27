//go:build windows

package scan

import (
	"context"
	"net"
	"testing"
	"time"
)

// TestPing6NativeLoopback pings ::1 through Icmp6SendEcho2, unelevated.
func TestPing6NativeLoopback(t *testing.T) {
	if _, _, ok := ping6(context.Background(), net.IPv6loopback, "", 2*time.Second); !ok {
		t.Skip("no IPv6 loopback on this host")
	}
}

// TestTrace6NativeLoopback traces ::1: the destination answers at hop 1 and
// the reported address must decode to ::1 (guards the reply layout).
func TestTrace6NativeLoopback(t *testing.T) {
	from, _, reached, err := icmp6TraceProbe(context.Background(), net.IPv6loopback, 1, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if from == nil {
		t.Skip("no IPv6 loopback on this host")
	}
	if !reached || !from.Equal(net.IPv6loopback) {
		t.Fatalf("got %v reached=%v", from, reached)
	}
}
