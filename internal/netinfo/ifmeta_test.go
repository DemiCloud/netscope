package netinfo

import (
	"encoding/binary"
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

func TestParseIfList(t *testing.T) {
	le := binary.LittleEndian
	msg := make([]byte, 16+152)
	le.PutUint16(msg, uint16(len(msg)))
	msg[3] = 0x0e
	le.PutUint16(msg[12:], 2)
	d := msg[16:]
	d[0] = 6
	for off, v := range map[int]uint64{16: 1e9, 24: 11, 32: 12, 40: 13, 48: 14, 64: 15, 72: 16, 96: 17} {
		le.PutUint64(d[off:], v)
	}
	other := []byte{8, 0, 5, 0x0c, 0, 0, 0, 0} // an address message is skipped
	want := bsdIfData{Type: 6, Baudrate: 1e9, Ipackets: 11, Ierrors: 12, Opackets: 13, Oerrors: 14, Ibytes: 15, Obytes: 16, Iqdrops: 17}
	if got := parseIfList(append(other, msg...)); len(got) != 1 || got[2] != want {
		t.Errorf("got %+v", got)
	}
	if got := parseIfList(msg[:40]); len(got) != 0 {
		t.Errorf("truncated dump: %+v", got)
	}
}
