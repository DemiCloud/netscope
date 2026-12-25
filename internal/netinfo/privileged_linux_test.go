//go:build linux

package netinfo

import (
	"context"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Privileged paths (netlink ARP/route delete, AF_PACKET DHCP capture) run
// inside a private network namespace so the host network is never touched:
//
//	go test -c -o /tmp/nsnetinfo ./internal/netinfo
//	sudo NETSCOPE_PRIV_TEST=1 unshare -n /tmp/nsnetinfo -test.run Privileged -test.v
func privNS(t *testing.T) (peerPID string) {
	t.Helper()
	if os.Getenv("NETSCOPE_PRIV_TEST") != "1" || os.Geteuid() != 0 {
		t.Skip("set NETSCOPE_PRIV_TEST=1 and run as root inside `unshare -n`")
	}
	if out, _ := exec.Command("ip", "-o", "link").Output(); strings.Count(string(out), "\n") > 1 {
		t.Fatal("not in a fresh network namespace: refusing to touch the host network")
	}
	peer := exec.Command("unshare", "-n", "sleep", "60")
	if err := peer.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = peer.Process.Kill(); _ = peer.Wait() })
	pid := strconv.Itoa(peer.Process.Pid)
	time.Sleep(200 * time.Millisecond)
	run := func(args ...string) {
		t.Helper()
		if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
			t.Fatalf("%v: %v: %s", args, err, out)
		}
	}
	run("ip", "link", "add", "veth0", "type", "veth", "peer", "name", "veth1")
	run("ip", "link", "set", "veth1", "netns", pid)
	run("ip", "addr", "add", "192.0.2.1/24", "dev", "veth0")
	run("ip", "link", "set", "veth0", "up")
	run("nsenter", "-t", pid, "-n", "ip", "addr", "add", "192.0.2.2/24", "dev", "veth1")
	run("nsenter", "-t", pid, "-n", "ip", "link", "set", "veth1", "up")
	time.Sleep(time.Second) // let the link come up
	return pid
}

func hasARP(ip string) bool {
	for _, e := range ReadARPTableFull() {
		if e.IP == ip {
			return true
		}
	}
	return false
}

func TestPrivilegedARPDeleteFlush(t *testing.T) {
	privNS(t)
	learn := func() {
		t.Helper()
		if out, err := exec.Command("ping", "-c1", "-W2", "192.0.2.2").CombinedOutput(); err != nil {
			t.Fatalf("ping: %v: %s", err, out)
		}
		if !hasARP("192.0.2.2") {
			t.Fatal("neighbour not learned")
		}
	}
	learn()
	if err := DeleteARPEntry("192.0.2.2"); err != nil {
		t.Fatalf("DeleteARPEntry: %v", err)
	}
	if hasARP("192.0.2.2") {
		t.Fatal("entry still present after DeleteARPEntry")
	}
	learn()
	if err := FlushARPCache(0); err != nil {
		t.Fatalf("FlushARPCache: %v", err)
	}
	if hasARP("192.0.2.2") {
		t.Fatal("entry still present after FlushARPCache")
	}
}

func TestPrivilegedRouteDelete(t *testing.T) {
	privNS(t)
	if out, err := exec.Command("ip", "route", "add", "198.51.100.0/24", "via", "192.0.2.2").CombinedOutput(); err != nil {
		t.Fatalf("route add: %v: %s", err, out)
	}
	found := func() bool {
		for _, r := range ReadRouteTable() {
			if r.Dest == "198.51.100.0" && r.Gateway == "192.0.2.2" {
				return true
			}
		}
		return false
	}
	if !found() {
		t.Fatal("route missing from ReadRouteTable")
	}
	if err := DeleteRouteEntry("198.51.100.0|255.255.255.0|192.0.2.2"); err != nil {
		t.Fatalf("DeleteRouteEntry: %v", err)
	}
	if found() {
		t.Fatal("route still present after DeleteRouteEntry")
	}
}

func TestPrivilegedRouteAdd(t *testing.T) {
	privNS(t)
	find := func() *RouteEntry {
		for _, r := range ReadRouteTable() {
			if r.Dest == "198.51.100.0" && r.Gateway == "192.0.2.2" {
				return &r
			}
		}
		return nil
	}
	if err := AddRouteEntry("198.51.100.0|255.255.255.0|192.0.2.2|50"); err != nil {
		t.Fatalf("AddRouteEntry: %v", err)
	}
	r := find()
	if r == nil || r.Metric != 50 || r.Interface != "veth0" {
		t.Fatalf("route after add = %+v", r)
	}
	if err := AddRouteEntry("198.51.100.0|255.255.255.0|192.0.2.2|50"); err == nil {
		t.Fatal("adding the same route twice should fail")
	}
	if err := DeleteRouteEntry("198.51.100.0|255.255.255.0|192.0.2.2"); err != nil {
		t.Fatalf("DeleteRouteEntry: %v", err)
	}
	if find() != nil {
		t.Fatal("route still present after delete")
	}
}

func TestPrivilegedDHCPCapture(t *testing.T) {
	pid := privNS(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	events := make(chan DHCPEvent, 8)
	if err := ListenDHCP(ctx, events); err != nil {
		t.Fatalf("ListenDHCP: %v", err)
	}
	const sender = `
import socket,struct
p=struct.pack('!BBBBIHHIIII',1,1,6,0,0xCAFE0001,0,0x8000,0,0,0,0)
p+=bytes([2,0,0,0,0,9])+bytes(10)+bytes(64)+bytes(128)+bytes([99,130,83,99,53,1,1,12,4])+b'host'+bytes([255])
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET,socket.SO_BROADCAST,1)
s.bind(('192.0.2.2',68))
s.sendto(p,('255.255.255.255',67))`
	// repeated to ride out capture start-up races
	go func() {
		for i := 0; i < 5 && ctx.Err() == nil; i++ {
			_ = exec.Command("nsenter", "-t", pid, "-n", "python3", "-c", sender).Run()
			time.Sleep(500 * time.Millisecond)
		}
	}()
	select {
	case ev := <-events:
		if ev.XID != 0xCAFE0001 || ev.ClientMAC == "" || ev.Hostname != "host" {
			t.Fatalf("event = %+v", ev)
		}
	case <-ctx.Done():
		t.Fatal("no DHCP event captured")
	}
}
