package netinfo

import "testing"

func TestGradeExposure(t *testing.T) {
	socks := []SocketEntry{
		{Proto: "TCP", LocalAddr: "0.0.0.0", LocalPort: 3389, State: "LISTEN"},
		{Proto: "TCP6", LocalAddr: "::", LocalPort: 3389, State: "LISTEN"},
		{Proto: "TCP", LocalAddr: "127.0.0.1", LocalPort: 23, State: "LISTEN"},
		{Proto: "TCP", LocalAddr: "192.0.2.10", LocalPort: 445, State: "ESTABLISHED"},
	}
	c := gradeExposure(socks)
	if c.Status != HardenWarn || c.Detail != "RDP (3389)" {
		t.Fatalf("got %+v", c)
	}
	if c := gradeExposure(socks[2:]); c.Status != HardenPass {
		t.Fatalf("loopback/established only: %+v", c)
	}
}
