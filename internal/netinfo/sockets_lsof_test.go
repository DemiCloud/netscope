package netinfo

import "testing"

func TestParseLsofFields(t *testing.T) {
	in := `p101
cexample-daemon
tIPv4
Ptcp
n*:22
TST=LISTEN
tIPv4
Ptcp
n192.0.2.5:51234->198.51.100.9:443
TST=ESTABLISHED
TQR=0
p202
cmdns
tIPv6
Pudp
n[2001:db8::1]:5353
`
	got := parseLsofFields(in)
	if len(got) != 3 {
		t.Fatalf("got %+v", got)
	}
	if got[0].Proto != "TCP" || got[0].LocalAddr != "0.0.0.0" || got[0].LocalPort != 22 || got[0].State != "LISTEN" || got[0].PID != 101 || got[0].Process != "example-daemon" {
		t.Errorf("listen: %+v", got[0])
	}
	if got[1].RemoteAddr != "198.51.100.9" || got[1].RemotePort != 443 || got[1].State != "ESTABLISHED" {
		t.Errorf("estab: %+v", got[1])
	}
	if got[2].Proto != "UDP6" || got[2].LocalAddr != "2001:db8::1" || got[2].PID != 202 {
		t.Errorf("udp6: %+v", got[2])
	}
}
