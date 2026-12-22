package netinfo

import (
	"reflect"
	"testing"
)

func TestSubnetsFromInterfaces(t *testing.T) {
	in := []InterfaceEntry{
		{Name: "lo", State: "up", Type: "loopback", Addrs4: []string{"127.0.0.1/8"}},
		{Name: "wan", State: "up", Type: "ethernet", Addrs4: []string{"203.0.113.7/24"}},
		{Name: "lan", State: "up", Type: "ethernet", Addrs4: []string{"192.168.1.2/24"}, Addrs6: []string{"fe80::1/64"}},
		{Name: "lan2", State: "up", Type: "ethernet", Addrs4: []string{"192.168.1.9/24", "10.0.5.1/16"}},
		{Name: "down", State: "down", Type: "ethernet", Addrs4: []string{"172.16.0.1/12"}},
		{Name: "bad", State: "up", Type: "ethernet", Addrs4: []string{"nonsense"}},
	}
	want := []string{"192.168.1.0/24", "10.0.0.0/16"}
	if got := SubnetsFromInterfaces(in); !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if got := SubnetsFromInterfaces(nil); len(got) != 0 {
		t.Errorf("empty input gave %v", got)
	}
}
