package netinfo

import (
	"slices"
	"testing"
)

func TestBSDIfKind(t *testing.T) {
	for typ, want := range map[uint8]string{6: "ethernet", 135: "ethernet", 71: "wifi", 131: "tunnel", 209: "virtual", 24: ""} {
		if got := bsdIfKind(typ); got != want {
			t.Errorf("bsdIfKind(%d) = %q, want %q", typ, got, want)
		}
	}
}

func TestParseResolvConf(t *testing.T) {
	servers, domain := parseResolvConf("# x\nsearch lan.example.com example.org\nnameserver 192.0.2.53\nnameserver 2001:db8::53\n")
	if want := []string{"192.0.2.53", "2001:db8::53"}; !slices.Equal(servers, want) || domain != "lan.example.com" {
		t.Errorf("got %v %q", servers, domain)
	}
	if _, domain = parseResolvConf("domain example.net\nsearch example.org\n"); domain != "example.net" {
		t.Errorf("domain line: %q", domain)
	}
}
