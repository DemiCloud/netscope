//go:build linux

package scan

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestProbeTCPInfoLoopback(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	info := probeTCPInfo(context.Background(), net.IPv4(127, 0, 0, 1), port, time.Second)
	if info.Tier != "tcpinfo" || info.WindowSize == 0 || !info.SACK || !info.TS || info.WScale < 0 {
		t.Errorf("loopback TCP_INFO fingerprint unexpected: %+v", info)
	}
}
