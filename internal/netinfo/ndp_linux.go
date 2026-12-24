//go:build linux

package netinfo

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"golang.org/x/sys/unix"
)

// ListenNDP captures ICMPv6 Neighbor Solicitation/Advertisement and mDNS
// responses to ff02::fb with an AF_PACKET socket and a kernel BPF filter,
// streaming decoded events to out until ctx is cancelled. Every up,
// non-loopback interface joins the all-multicast set for the lifetime of the
// capture, which delivers the solicited-node and mDNS groups without full
// promiscuous mode. Requires CAP_NET_RAW.
func ListenNDP(ctx context.Context, out chan<- NDPEvent) error {
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, int(htons(unix.ETH_P_IPV6)))
	if err != nil {
		if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
			return errors.New("ndp listen: needs root or CAP_NET_RAW")
		}
		return fmt.Errorf("ndp listen: %w", err)
	}
	prog := ndpFilter()
	insns := make([]unix.SockFilter, len(prog))
	for i, r := range prog {
		insns[i] = unix.SockFilter{Code: r.Op, Jt: r.Jt, Jf: r.Jf, K: r.K}
	}
	fprog := unix.SockFprog{Len: uint16(len(insns)), Filter: &insns[0]}
	if err := unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &fprog); err != nil {
		unix.Close(fd)
		return fmt.Errorf("ndp listen: attach filter: %w", err)
	}
	ifaces, _ := net.Interfaces()
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 || len(ifc.HardwareAddr) != 6 {
			continue
		}
		mreq := unix.PacketMreq{Ifindex: int32(ifc.Index), Type: unix.PACKET_MR_ALLMULTI}
		_ = unix.SetsockoptPacketMreq(fd, unix.SOL_PACKET, unix.PACKET_ADD_MEMBERSHIP, &mreq)
	}
	tv := unix.Timeval{Usec: 500000}
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)

	go func() {
		defer unix.Close(fd) // closing drops the memberships
		buf := make([]byte, 65536)
		for ctx.Err() == nil {
			n, _, err := unix.Recvfrom(fd, buf, 0)
			if err != nil {
				if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
					continue
				}
				return
			}
			if ev, ok := ndpFromEthernet(buf[:n]); ok {
				ev.Time = time.Now()
				select {
				case out <- ev:
				case <-ctx.Done():
					return
				}
			}
		}
	}()
	return nil
}
