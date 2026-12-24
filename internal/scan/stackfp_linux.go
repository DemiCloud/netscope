//go:build linux

package scan

import (
	"context"
	"net"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
)

// probeTCPInfo is the unprivileged fallback: it makes an ordinary connect and
// reads what the peer negotiated from the kernel's TCP_INFO. It needs no
// elevation but cannot see option order, TTL or IP ID.
func probeTCPInfo(ctx context.Context, ip net.IP, port int, timeout time.Duration) SYNProbeInfo {
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(port)))
	if err != nil {
		return SYNProbeInfo{}
	}
	defer conn.Close()
	tc, ok := conn.(*net.TCPConn)
	if !ok {
		return SYNProbeInfo{}
	}
	rc, err := tc.SyscallConn()
	if err != nil {
		return SYNProbeInfo{}
	}
	var info SYNProbeInfo
	_ = rc.Control(func(fd uintptr) {
		ti, err := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
		if err != nil || ti.Snd_wnd == 0 || ti.Snd_wnd > 65535 {
			return
		}
		raw, _ := unix.GetsockoptString(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
		info = tcpInfoToProbe(ti.Options, ti.Snd_mss, ti.Snd_wnd, rawWScale(raw))
	})
	return info
}

// rawWScale reads tcpi_snd_wscale (low nibble of byte 6; x/sys does not
// expose the bitfield byte). Returns 0 when the buffer is short.
func rawWScale(raw string) uint8 {
	if len(raw) < 7 {
		return 0
	}
	return raw[6] & 0x0F
}
