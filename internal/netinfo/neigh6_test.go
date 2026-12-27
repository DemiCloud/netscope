package netinfo

import (
	"encoding/binary"
	"net"
	"testing"
)

func TestParseNdpAn(t *testing.T) {
	text := `Neighbor                        Linklayer Address  Netif Expire    S Flags
fe80::1%en0                     2:0:0:0:0:1        en0   23h59m38s S R
2001:db8::9                     (incomplete)       en0   expired   N
ff02::1%en0                     33:33:0:0:0:1      en0   permanent R
2001:db8::7                     0:0:5e:0:53:7      en0   9s        R
`
	got := parseNdpAn(text, nil)
	if len(got) != 2 || got[0].IP != "fe80::1" || got[0].MAC != "02:00:00:00:00:01" ||
		got[1].IP != "2001:db8::7" || got[1].MAC != "00:00:5e:00:53:07" {
		t.Errorf("parseNdpAn = %+v", got)
	}
}

func TestParseIPNetTable2(t *testing.T) {
	le := binary.LittleEndian
	buf := make([]byte, 8+2*88)
	le.PutUint32(buf, 2)
	row := func(i int, ip string, state uint32, mac net.HardwareAddr) {
		r := buf[8+i*88:]
		le.PutUint16(r, 23)
		copy(r[8:24], net.ParseIP(ip))
		le.PutUint32(r[28:], 7)
		copy(r[40:], mac)
		le.PutUint32(r[72:], uint32(len(mac)))
		le.PutUint32(r[76:], state)
	}
	row(0, "2001:db8::5", 5, net.HardwareAddr{0, 0, 0x5e, 0, 0x53, 5})
	row(1, "2001:db8::6", 1, net.HardwareAddr{0, 0, 0x5e, 0, 0x53, 6}) // incomplete
	got := parseIPNetTable2(buf, le)
	if len(got) != 1 || got[0].IP != "2001:db8::5" || got[0].MAC != "00:00:5e:00:53:05" || got[0].IfIndex != 7 {
		t.Errorf("parseIPNetTable2 = %+v", got)
	}
}
