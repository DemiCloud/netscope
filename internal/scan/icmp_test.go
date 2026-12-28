//go:build linux

package scan

import (
	"context"
	"net"
	"testing"
	"time"

	"golang.org/x/net/icmp"
)

// Root takes the raw-socket path in ping, which once panicked on every call.
// Unprivileged runs skip; `unshare -rn` with lo up runs it without real root.
func TestPingRawLoopback(t *testing.T) {
	c, err := icmp.ListenPacket("ip4:icmp", "127.0.0.1")
	if err != nil {
		t.Skipf("no raw ICMP socket: %v", err)
	}
	c.Close()
	_, ttl, ok := ping(context.Background(), net.IPv4(127, 0, 0, 1), time.Second)
	if !ok || ttl == 0 {
		t.Fatalf("ping(127.0.0.1) ok=%v ttl=%d, want a reply with a TTL", ok, ttl)
	}
}
