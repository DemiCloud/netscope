package netinfo

import "testing"

func TestSplitRouteMetric(t *testing.T) {
	cases := []struct {
		in, want string
		bad      bool
	}{
		{"192.0.2.0|255.255.255.0|198.51.100.1", "192.0.2.0|255.255.255.0|198.51.100.1", false},
		{"192.0.2.0|255.255.255.0|198.51.100.1|0", "192.0.2.0|255.255.255.0|198.51.100.1", false},
		{"192.0.2.0|255.255.255.0|198.51.100.1|", "192.0.2.0|255.255.255.0|198.51.100.1", false},
		{"192.0.2.0|255.255.255.0|198.51.100.1|50", "", true},
	}
	for _, c := range cases {
		got, err := splitRouteMetric(c.in)
		if (err != nil) != c.bad || got != c.want {
			t.Errorf("splitRouteMetric(%q) = %q, %v", c.in, got, err)
		}
	}
}
