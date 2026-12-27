package scan

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestExpandTargetIPv6(t *testing.T) {
	got, err := expandTarget("2001:db8::1")
	if err != nil || len(got) != 1 || got[0].String() != "2001:db8::1" {
		t.Fatalf("single: %v %v", got, err)
	}
	got, err = expandTarget("fe80::1%eth0")
	if err != nil || len(got) != 1 || got[0].String() != "fe80::1" {
		t.Fatalf("zoned: %v %v", got, err)
	}
	got, err = expandTarget("2001:db8::/120")
	if err != nil || len(got) != 256 {
		t.Fatalf("/120: %d %v", len(got), err)
	}
	if got[0].String() != "2001:db8::" || got[255].String() != "2001:db8::ff" {
		t.Errorf("range ends: %v %v", got[0], got[255])
	}
	if _, err := expandTarget("2001:db8::/64"); err == nil {
		t.Error("a /64 must be refused")
	}
	if got, err := expandTarget("192.0.2.0/30"); err != nil || len(got) != 2 {
		t.Errorf("IPv4 unchanged: %v %v", got, err)
	}
}

func TestExpandTargetHostname(t *testing.T) {
	ips, err := expandTarget("localhost")
	if err != nil || len(ips) == 0 {
		t.Fatalf("localhost: %v %v", ips, err)
	}
	for _, ip := range ips {
		if !ip.IsLoopback() {
			t.Errorf("localhost resolved to non-loopback %v", ip)
		}
	}
	if _, err := expandTarget("no-such-host.invalid"); err == nil {
		t.Error("unresolvable name should error")
	}
}

func TestPing6Loopback(t *testing.T) {
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skip("no IPv6 loopback")
	}
	ln.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, _, ok := ping6(ctx, net.IPv6loopback, "", time.Second); !ok {
		t.Skip("ICMPv6 sockets unavailable (needs privilege or ping_group_range)")
	}
}

func TestScanPortsIPv6Loopback(t *testing.T) {
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skip("no IPv6 loopback")
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	got := scanPorts(context.Background(), net.IPv6loopback, []int{port}, time.Second, nil, 4)
	if len(got) != 1 || got[0] != port {
		t.Errorf("open ports on ::1 = %v, want [%d]", got, port)
	}
	if !probeTCPOpen(context.Background(), net.IPv6loopback, port, time.Second) {
		t.Error("probeTCPOpen failed on ::1")
	}
}

func TestPingAllNodes6Returns(t *testing.T) {
	done := make(chan struct{})
	go func() {
		pingAllNodes6(context.Background(), 300*time.Millisecond, func(net.IP, string) {})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("pingAllNodes6 ignored its timeout")
	}
}
