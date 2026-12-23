package scan

import (
	"net"
	"reflect"
	"testing"
)

func hostR(ip string, mod func(*Result)) Result {
	r := Result{IP: net.ParseIP(ip), Alive: true}
	if mod != nil {
		mod(&r)
	}
	return r
}

func TestDiff(t *testing.T) {
	macA, _ := net.ParseMAC("aa:bb:cc:00:00:01")
	macB, _ := net.ParseMAC("aa:bb:cc:00:00:02")
	type want struct {
		ip   string
		kind ChangeKind
		port int
	}
	tests := []struct {
		name      string
		prev, cur []Result
		want      []want
		summary   string
	}{
		{"empty", nil, nil, nil, "no changes"},
		{"new and gone",
			[]Result{hostR("192.0.2.10", nil)},
			[]Result{hostR("192.0.2.2", nil)},
			[]want{{"192.0.2.2", ChangeNewHost, 0}, {"192.0.2.10", ChangeHostGone, 0}}, "1 new, 1 gone"},
		{"dead host is absent",
			[]Result{hostR("192.0.2.1", func(r *Result) { r.Alive = false })},
			[]Result{hostR("192.0.2.1", nil)},
			[]want{{"192.0.2.1", ChangeNewHost, 0}}, "1 new"},
		{"partial ignored",
			[]Result{hostR("192.0.2.1", func(r *Result) { r.Partial = true })},
			[]Result{hostR("192.0.2.1", func(r *Result) { r.Partial = true })},
			nil, "no changes"},
		{"ports",
			[]Result{hostR("192.0.2.1", func(r *Result) { r.OpenPorts = []int{22, 80} })},
			[]Result{hostR("192.0.2.1", func(r *Result) { r.OpenPorts = []int{80, 443} })},
			[]want{{"192.0.2.1", ChangePortClosed, 22}, {"192.0.2.1", ChangePortOpened, 443}}, "2 changed"},
		{"mac changed",
			[]Result{hostR("192.0.2.1", func(r *Result) { r.MAC = macA })},
			[]Result{hostR("192.0.2.1", func(r *Result) { r.MAC = macB })},
			[]want{{"192.0.2.1", ChangeMACChanged, 0}}, "1 changed"},
		{"mac missing is not a change",
			[]Result{hostR("192.0.2.1", func(r *Result) { r.MAC = macA })},
			[]Result{hostR("192.0.2.1", nil)},
			nil, "no changes"},
		{"os changed",
			[]Result{hostR("192.0.2.1", func(r *Result) { r.OS, r.OSConfidence = OSLinux, 80 })},
			[]Result{hostR("192.0.2.1", func(r *Result) { r.OS, r.OSConfidence = OSWindows, 60 })},
			[]want{{"192.0.2.1", ChangeOSChanged, 0}}, "1 changed"},
		{"os low confidence ignored",
			[]Result{hostR("192.0.2.1", func(r *Result) { r.OS, r.OSConfidence = OSLinux, 80 })},
			[]Result{hostR("192.0.2.1", func(r *Result) { r.OS, r.OSConfidence = OSWindows, 20 })},
			nil, "no changes"},
		{"service changed",
			[]Result{hostR("192.0.2.1", func(r *Result) { r.PortServices = []PortService{{Port: 22, Name: "OpenSSH", Version: "9.0"}} })},
			[]Result{hostR("192.0.2.1", func(r *Result) { r.PortServices = []PortService{{Port: 22, Name: "OpenSSH", Version: "9.3"}} })},
			[]want{{"192.0.2.1", ChangeServiceChanged, 22}}, "1 changed"},
		{"numeric ip order",
			nil,
			[]Result{hostR("192.0.2.100", nil), hostR("192.0.2.9", nil)},
			[]want{{"192.0.2.9", ChangeNewHost, 0}, {"192.0.2.100", ChangeNewHost, 0}}, "2 new"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cs := Diff(tc.prev, tc.cur)
			var got []want
			for _, c := range cs {
				got = append(got, want{c.IP.String(), c.Kind, c.Port})
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
			if s := Summarize(cs); s != tc.summary {
				t.Errorf("summary %q, want %q", s, tc.summary)
			}
		})
	}
}

func TestChangeDetail(t *testing.T) {
	c := Change{IP: net.ParseIP("192.0.2.1"), Kind: ChangeMACChanged, Old: "a", New: "b"}
	if got := c.Detail(); got != "MAC a -> b" {
		t.Errorf("got %q", got)
	}
}
