//go:build !windows

package scan

import (
	"encoding/binary"
	"net"
	"testing"
)

func TestBuildSYNPacketVariants(t *testing.T) {
	src, dst := net.IPv4(192, 0, 2, 1), net.IPv4(192, 0, 2, 10)
	for i, v := range synVariants {
		pkt := buildSYNPacket(src, dst, 50000+uint16(i), 80, 7, i)
		if len(pkt) != 40+len(v.opts) || int(binary.BigEndian.Uint16(pkt[2:4])) != len(pkt) {
			t.Fatalf("variant %d: length %d", i, len(pkt))
		}
		tcp := pkt[20:]
		if int(tcp[12]>>4)*4 != 20+len(v.opts) || tcp[13] != 0x02 || binary.BigEndian.Uint16(tcp[14:16]) != v.win {
			t.Errorf("variant %d: bad TCP header % x", i, tcp[:20])
		}
		if got, want := parseTCPOpts(tcp[20:]), parseTCPOpts(v.opts); got != want {
			t.Errorf("variant %d: options %q, want %q", i, got, want)
		}
		if internetChecksum(pkt[:20]) != 0 || tcpChecksum(src.To4(), dst.To4(), tcp) != 0 {
			t.Errorf("variant %d: checksum does not verify", i)
		}
	}
}
