package guidg

import (
	"slices"
	"testing"
)

func TestGroupServices(t *testing.T) {
	rows := [][]string{
		{"_ipp._tcp", "192.0.2.5", "printer", "1.0", "631", ""},
		{"_ipp._tcp", "192.0.2.9", "plotter", "1.1", "631", "2001:db8::9"},
		{"_ipp._tcp", "192.0.2.5", "printer", "1.0", "631", ""},
		{"_http._tcp", "192.0.2.5", "printer", "", "80", ""},
		{"short"},
	}
	want := [][]string{
		{"_http._tcp", "80", "1", "192.0.2.5", ""},
		{"_ipp._tcp", "631", "2", "192.0.2.5, 192.0.2.9", "1.0, 1.1"},
	}
	got := groupServices(rows)
	if !slices.EqualFunc(got, want, slices.Equal[[]string]) {
		t.Errorf("got %q, want %q", got, want)
	}
}
