package guidg

import (
	"strings"
	"testing"

	"github.com/demicloud/netscope/internal/scan"
)

func TestStatusText(t *testing.T) {
	tests := []struct {
		name    string
		in      statusInfo
		want    []string
		wantNot []string
	}{
		{
			name: "local elevated dhcp off",
			in: statusInfo{
				Name: "This Computer", Running: true, Elevated: true, Hosts: 3, GUIVersion: "v1.2.3",
				Info:     scan.ServiceMsg{AppVersion: "v1.2.3", ProtoVersion: 2, Hostname: "box", OS: "linux", Arch: "amd64", Capabilities: []string{"arp", "dhcp"}, HostChangesAllowed: true},
				Listener: listening(false, false, false),
			},
			want: []string{"Sensor: This Computer", "Kind: local", "Transport: child process", "State: running",
				"Privilege: Elevated", "OS/Arch: linux/amd64", "Capabilities: arp, dhcp", "Host changes allowed: yes",
				"mDNS: listening", "DHCP: not listening", "Hosts this session: 3", "GUI version: v1.2.3"},
			wantNot: []string{"Listener:", "Proxy mode", "Sensor ID"},
		},
		{
			name: "remote ssh",
			in: statusInfo{
				Name: "lab", Remote: true, Via: "SSH", Daemon: true, Running: true,
				Info:     scan.ServiceMsg{SensorID: "abc123"},
				Listener: listening(true, true, true), ProxyOn: true,
			},
			want: []string{"Sensor: lab", "Kind: remote", "Transport: SSH", "Privilege: User",
				"Sensor ID: abc123", "Host changes allowed: no", "DHCP: listening",
				"Proxy mode: on (multicast listeners are not routable over SOCKS5)"},
		},
		{
			name: "bind error",
			in: statusInfo{
				Name: "This Computer", Daemon: true,
				Listener: listenerMsg("Not listening \u2014 bind error: address in use"),
			},
			want: []string{"Transport: daemon", "State: starting",
				"Listener: Not listening \u2014 bind error: address in use", "mDNS: not listening"},
		},
		{
			name:    "empty fields omitted",
			in:      statusInfo{Name: "x"},
			wantNot: []string{"Sensor version", "Protocol", "Hostname", "OS/Arch", "Sensor ID", "Capabilities", "GUI version"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := statusText(tc.in)
			for _, s := range tc.want {
				if !strings.Contains(got, s) {
					t.Errorf("missing %q in:\n%s", s, got)
				}
			}
			for _, s := range tc.wantNot {
				if strings.Contains(got, s) {
					t.Errorf("unexpected %q in:\n%s", s, got)
				}
			}
		})
	}
}

func TestSensorStale(t *testing.T) {
	for _, c := range []struct {
		sensor, gui string
		want        bool
	}{{"v1.0.0", "v1.0.0", false}, {"v1.0.0", "v1.1.0", true}, {"dev", "v1.1.0", false}, {"", "v1.1.0", false}, {"v1.0.0", "dev", false}} {
		if got := sensorStale(c.sensor, c.gui); got != c.want {
			t.Errorf("sensorStale(%q,%q)=%v", c.sensor, c.gui, got)
		}
	}
}

func TestProtoNotice(t *testing.T) {
	M, m := scan.ProtocolVersion, scan.ProtocolMinor
	cases := []struct {
		msg  scan.ServiceMsg
		want string
	}{
		{scan.ServiceMsg{}, ""},
		{scan.ServiceMsg{Ready: true, ProtoVersion: M, ProtoMinor: m}, ""},
		{scan.ServiceMsg{Ready: true, ProtoVersion: M + 1}, "unsupported"},
		{scan.ServiceMsg{Ready: true, ProtoVersion: M, ProtoMinor: m + 1}, "newer protocol"},
	}
	for _, c := range cases {
		if got := protoNotice(c.msg); !strings.Contains(got, c.want) || (c.want == "") != (got == "") {
			t.Errorf("%+v: %q, want contains %q", c.msg, got, c.want)
		}
	}
}
