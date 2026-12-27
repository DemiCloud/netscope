package netinfo

import "testing"

func TestIsPrivate(t *testing.T) {
	cases := map[string]bool{
		"192.168.1.0/24": true,
		"::1":            true,
		"[::1]":          true,
		"fe80::1%eth0":   true,
		"fd00::/120":     true,
		"fe80::/64":      true,
		"2001:db8::1":    false,
		"2001:db8::/120": false,
		"example.com":    false,
		"8.8.8.8":        false,
	}
	for in, want := range cases {
		if got := IsPrivate(in); got != want {
			t.Errorf("IsPrivate(%q) = %v, want %v", in, got, want)
		}
	}
}
