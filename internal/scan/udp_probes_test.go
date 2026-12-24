package scan

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"
)

// fakeUDP serves handler on a loopback UDP port until the test ends. The
// handler gets the request and returns the reply (nil = stay silent).
func fakeUDP(t *testing.T, handler func(req []byte) []byte) int {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("no loopback UDP: %v", err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if resp := handler(append([]byte(nil), buf[:n]...)); resp != nil {
				// Reply from a fresh socket like a real TFTP server (TID);
				// harmless for DNS/NTP which use a connected client socket
				// only when the source matches, so reply from pc there.
				if n > 2 && buf[0] == 0 && buf[1] == tftpOpRRQ && bytes.HasSuffix(buf[:n], []byte("octet\x00")) {
					rc, err := net.ListenPacket("udp", "127.0.0.1:0")
					if err == nil {
						_, _ = rc.WriteTo(resp, from)
						rc.Close()
					}
					continue
				}
				_, _ = pc.WriteTo(resp, from)
			}
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr).Port
}

func TestProbeUDPServicesLoopback(t *testing.T) {
	dnsPort := fakeUDP(t, func(req []byte) []byte {
		resp := append([]byte(nil), req...)
		resp[2] |= 0x80 // QR
		resp[3] |= 0x80 // RA
		return resp
	})
	ntpPort := fakeUDP(t, func(req []byte) []byte {
		if len(req) != 48 || req[0]&7 != 3 {
			return nil
		}
		r := make([]byte, 48)
		r[0] = 4<<3 | 4
		r[1] = 2
		copy(r[12:16], []byte{192, 0, 2, 9})
		copy(r[24:32], req[40:48])
		return r
	})
	tftpPort := fakeUDP(t, func(req []byte) []byte {
		return []byte{0, 5, 0, 1, 'n', 'o', 'p', 'e', 0}
	})
	ports := udpProbePorts{DNS: dnsPort, NTP: ntpPort, TFTP: tftpPort}
	got := probeUDPServicesAt(context.Background(), net.ParseIP("127.0.0.1"), ports, time.Second)
	if len(got) != 3 {
		t.Fatalf("got %d services: %+v", len(got), got)
	}
	by := map[string]PortService{}
	for _, p := range got {
		by[p.Name] = p
		if p.Proto != "udp" || p.ID == "" {
			t.Errorf("%s: proto/id %+v", p.Name, p)
		}
	}
	if d := by["DNS"].Details; d["dns_recursion"] != "true" || d["dns_rcode"] != "0" {
		t.Errorf("dns %+v", d)
	}
	if n := by["NTP"]; n.Version != "4" || n.Details["ntp_stratum"] != "2" || n.Details["ntp_refid"] != "192.0.2.9" {
		t.Errorf("ntp %+v", n)
	}
	if d := by["TFTP"].Details; d["tftp_error"] != "1 nope" || d["tftp_open"] != "" {
		t.Errorf("tftp %+v", d)
	}
}

func TestProbeTFTPOpen(t *testing.T) {
	port := fakeUDP(t, func(req []byte) []byte { return append([]byte{0, 3, 0, 1}, "hello"...) })
	ps := probeTFTPUDP(context.Background(), net.ParseIP("127.0.0.1"), port, time.Second)
	if ps == nil || ps.Details["tftp_open"] != "true" {
		t.Errorf("%+v", ps)
	}
}

func TestProbeUDPRejectsBadResponses(t *testing.T) {
	junk := func([]byte) []byte { return []byte("not a protocol reply at all, just junk bytes....") }
	ports := udpProbePorts{DNS: fakeUDP(t, junk), NTP: fakeUDP(t, junk), TFTP: fakeUDP(t, junk)}
	if got := probeUDPServicesAt(context.Background(), net.ParseIP("127.0.0.1"), ports, 300*time.Millisecond); len(got) != 0 {
		t.Errorf("junk classified: %+v", got)
	}
	// Silent servers.
	silent := func([]byte) []byte { return nil }
	ports = udpProbePorts{DNS: fakeUDP(t, silent), NTP: fakeUDP(t, silent), TFTP: fakeUDP(t, silent)}
	if got := probeUDPServicesAt(context.Background(), net.ParseIP("127.0.0.1"), ports, 200*time.Millisecond); len(got) != 0 {
		t.Errorf("silent classified: %+v", got)
	}
}
