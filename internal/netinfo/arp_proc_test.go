package netinfo

import "testing"

func TestParseProcNetARP(t *testing.T) {
	in := `IP address       HW type     Flags       HW address            Mask     Device
192.0.2.1        0x1         0x2         02:00:00:00:00:01     *        eth0
192.0.2.9        0x1         0x0         00:00:00:00:00:00     *        eth0
192.0.2.20       0x1         0x6         02:00:00:00:00:14     *        eth0
`
	got := parseProcNetARP(in, func(string) uint32 { return 2 })
	if len(got) != 2 {
		t.Fatalf("got %d entries: %+v", len(got), got)
	}
	if got[0].IP != "192.0.2.1" || got[0].MAC != "02:00:00:00:00:01" || got[0].Type != "dynamic" || got[0].IfIndex != 2 || got[0].Interface == "" {
		t.Errorf("entry 0: %+v", got[0])
	}
	if got[1].Type != "static" {
		t.Errorf("entry 1: %+v", got[1])
	}
}

func TestParseArpAn(t *testing.T) {
	in := `? (192.0.2.1) at 2:0:0:0:0:1 on en0 ifscope [ethernet]
? (192.0.2.9) at (incomplete) on en0 ifscope [ethernet]
? (192.0.2.255) at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]
? (224.0.0.251) at 1:0:5e:0:0:fb on en0 ifscope permanent [ethernet]
host.example (192.0.2.30) at 2:0:0:0:0:1e on en1 ifscope permanent [ethernet]
`
	got := parseArpAn(in, nil)
	if len(got) != 2 {
		t.Fatalf("got %+v", got)
	}
	if got[0].MAC != "02:00:00:00:00:01" || got[0].Type != "dynamic" {
		t.Errorf("entry 0: %+v", got[0])
	}
	if got[1].IP != "192.0.2.30" || got[1].Type != "static" {
		t.Errorf("entry 1: %+v", got[1])
	}
}
