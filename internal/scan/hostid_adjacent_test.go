package scan

import (
	"testing"
	"time"
)

func TestHostIDAdjacentMACHint(t *testing.T) {
	cases := []struct {
		name string
		macs [2]string
		want bool
	}{
		{"consecutive", [2]string{"00:00:5e:00:53:10", "00:00:5e:00:53:11"}, true},
		{"consecutive down", [2]string{"00:00:5e:00:53:11", "00:00:5e:00:53:10"}, true},
		{"gap of two", [2]string{"00:00:5e:00:53:10", "00:00:5e:00:53:12"}, false},
		{"other vendor", [2]string{"00:00:5e:00:53:10", "00:00:5f:00:53:11"}, false},
		{"no carry into vendor bytes", [2]string{"00:00:5e:00:53:ff", "00:00:5e:00:54:00"}, false},
		{"randomised", [2]string{"02:00:00:00:00:01", "02:00:00:00:00:02"}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var h hostTable
			now := time.Now()
			for i, mac := range c.macs {
				m := arpMsg([]string{"192.0.2.1", "192.0.2.2"}[i], mac)
				h.observe(&m, now)
			}
			a, b := h.hosts["192.0.2.1"], h.hosts["192.0.2.2"]
			if a.ID == b.ID {
				t.Fatal("adjacent MACs must not merge the devices")
			}
			if got := b.MaybeSame == a.ID; got != c.want {
				t.Errorf("MaybeSame = %q, want hint %v", b.MaybeSame, c.want)
			}
		})
	}
}
