package netinfo

import (
	"net"
	"testing"
)

func TestRouteEntries(t *testing.T) {
	rs := []bsdRoute{
		{Flags: bsdRTFUp | bsdRTFGateway | bsdRTFStatic, IfIndex: 2, Dst: net.IPv4zero, Gateway: net.ParseIP("192.0.2.1"), Mask: net.IPv4zero},
		{Flags: bsdRTFUp, IfIndex: 3, Dst: net.ParseIP("192.0.2.0"), Mask: net.IPv4(255, 255, 255, 0)},
		{Flags: bsdRTFUp | bsdRTFHost, IfIndex: 1, Dst: net.ParseIP("127.0.0.1")},
		{Flags: bsdRTFUp | bsdRTFGateway | bsdRTFBlackhole, Dst: net.ParseIP("198.51.100.0"), Gateway: net.ParseIP("127.0.0.1"), Mask: net.IPv4(255, 255, 255, 0)},
		{Flags: bsdRTFUp | bsdRTFGateway | bsdRTFDynamic, Dst: net.ParseIP("203.0.113.9"), Gateway: net.ParseIP("192.0.2.2")},
		{Flags: bsdRTFUp | bsdRTFLLInfo, Dst: net.ParseIP("192.0.2.7"), GwMAC: net.HardwareAddr{2, 0, 0, 0, 0, 7}},
		{Flags: bsdRTFGateway, Dst: net.ParseIP("10.0.0.0")}, // not up
	}
	got := routeEntries(rs)
	want := []RouteEntry{
		{Dest: "0.0.0.0", Mask: "0.0.0.0", Gateway: "192.0.2.1", IfIndex: 2, Protocol: "static", Type: "indirect"},
		{Dest: "192.0.2.0", Mask: "255.255.255.0", Gateway: "0.0.0.0", IfIndex: 3, Protocol: "kernel", Type: "direct"},
		{Dest: "127.0.0.1", Mask: "255.255.255.255", Gateway: "0.0.0.0", IfIndex: 1, Protocol: "kernel", Type: "direct"},
		{Dest: "198.51.100.0", Mask: "255.255.255.0", Gateway: "127.0.0.1", Protocol: "kernel", Type: "blackhole"},
		{Dest: "203.0.113.9", Mask: "255.255.255.255", Gateway: "192.0.2.2", Protocol: "redirect", Type: "indirect"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d entries, want %d: %+v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("entry %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestARPEntries(t *testing.T) {
	rs := []bsdRoute{
		{Flags: bsdRTFUp | bsdRTFLLInfo, IfIndex: 3, Dst: net.ParseIP("192.0.2.7"), GwMAC: net.HardwareAddr{2, 0, 0, 0, 0, 7}},
		{Flags: bsdRTFUp | bsdRTFLLInfo | bsdRTFStatic, IfIndex: 3, Dst: net.ParseIP("192.0.2.8"), GwMAC: net.HardwareAddr{2, 0, 0, 0, 0, 8}},
		{Flags: bsdRTFUp | bsdRTFLLInfo, Dst: net.ParseIP("192.0.2.9")},                                                          // incomplete
		{Flags: bsdRTFUp | bsdRTFLLInfo, Dst: net.ParseIP("192.0.2.255"), GwMAC: net.HardwareAddr{255, 255, 255, 255, 255, 255}}, // broadcast
		{Flags: bsdRTFUp, Dst: net.ParseIP("192.0.2.0"), Mask: net.IPv4(255, 255, 255, 0)},                                       // plain route
	}
	got := arpEntries(rs)
	want := []ARPResult{
		{IP: "192.0.2.7", MAC: "02:00:00:00:00:07", Type: "dynamic", IfIndex: 3},
		{IP: "192.0.2.8", MAC: "02:00:00:00:00:08", Type: "static", IfIndex: 3},
	}
	if len(got) != len(want) {
		t.Fatalf("got %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("entry %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}
