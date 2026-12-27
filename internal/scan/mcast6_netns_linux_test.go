//go:build linux

package scan

import (
	"context"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// These tests run the real IPv6 multicast code over a veth pair inside a
// private network namespace (unshare -Urn, no root needed). The outer run
// re-executes the test binary in the namespace; the inner run does the work.

const netnsEnv = "NETSCOPE_TEST_NETNS"

// inNetns runs test name inside a fresh network namespace with the link pair
// v0 and v1 up, and reports whether the caller is that inner run.
func inNetns(t *testing.T, name string) (inner bool) {
	t.Helper()
	if os.Getenv(netnsEnv) == "1" {
		return true
	}
	for _, tool := range []string{"unshare", "ip", "sysctl"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not installed", tool)
		}
	}
	script := `set -e
sysctl -qw net.ipv6.conf.default.accept_dad=0
ip link add v0 type veth peer name v1
ip link set v0 up
ip link set v1 up
exec "$0" -test.run "^` + name + `$" -test.v`
	cmd := exec.Command("unshare", "-Urn", "sh", "-c", script, os.Args[0])
	cmd.Env = append(os.Environ(), netnsEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		s := string(out)
		if strings.Contains(s, "Operation not permitted") || strings.Contains(s, "unshare failed") {
			t.Skipf("no unprivileged network namespace: %s", strings.TrimSpace(s))
		}
		t.Fatalf("in namespace: %v\n%s", err, s)
	}
	return false
}

func linkLocalOf(t *testing.T, ifname string) net.IP {
	t.Helper()
	ifc, err := net.InterfaceByName(ifname)
	if err != nil {
		t.Fatal(err)
	}
	addrs, _ := ifc.Addrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() == nil && n.IP.IsLinkLocalUnicast() {
			return n.IP
		}
	}
	t.Fatalf("%s has no link-local address", ifname)
	return nil
}

func TestPingAllNodes6Netns(t *testing.T) {
	if !inNetns(t, "TestPingAllNodes6Netns") {
		return
	}
	want := linkLocalOf(t, "v1")
	var got []string
	found := false
	pingAllNodes6(context.Background(), 2*time.Second, func(ip net.IP, iface string) {
		got = append(got, ip.String()+"%"+iface)
		if ip.Equal(want) {
			found = true
		}
	})
	if !found {
		t.Fatalf("ff02::1 sweep found %v, want %s", got, want)
	}
}

func TestSSDPv6Netns(t *testing.T) {
	if !inNetns(t, "TestSSDPv6Netns") {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	const reply = "HTTP/1.1 200 OK\r\nST: upnp:rootdevice\r\nSERVER: test/1.0 UPnP/1.1 demo/1.0\r\n" +
		"LOCATION: http://[fe80::1]:49152/desc.xml\r\nUSN: uuid:00000000-0000-0000-0000-000000000001\r\n\r\n"
	go listenV6Group(ctx, ssdpGroup6, 1900, func(src net.Addr, data []byte) {
		if !strings.HasPrefix(string(data), "M-SEARCH") {
			return
		}
		if c, err := net.Dial("udp6", src.String()); err == nil {
			c.Write([]byte(reply))
			c.Close()
		}
	})
	time.Sleep(500 * time.Millisecond) // let the group joins settle

	var from []net.IP
	var svc ServiceInfo
	streamSSDP(ctx, 2*time.Second, func(ip net.IP, s ServiceInfo) {
		if ip.To4() == nil {
			from, svc = append(from, ip), s
		}
	})
	if len(from) == 0 {
		t.Fatal("no IPv6 SSDP response over the link")
	}
	if !from[0].IsLinkLocalUnicast() || svc.Source != "ssdp" || svc.Type != "upnp:rootdevice" || svc.Port != 49152 {
		t.Errorf("response from %v parsed as %+v", from[0], svc)
	}
}
