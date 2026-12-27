package scan

import (
	"net"
	"testing"
)

func TestIPOfKeepsIPv6(t *testing.T) {
	if got := ipOf(net.ParseIP("192.0.2.1")); len(got) != 4 {
		t.Errorf("IPv4 should be 4 bytes, got %d", len(got))
	}
	if got := ipOf(net.ParseIP("2001:db8::1")); got == nil || got.To4() != nil {
		t.Errorf("IPv6 must pass through, got %v", got)
	}
	if ipOf(nil) != nil {
		t.Error("nil must stay nil")
	}
}
