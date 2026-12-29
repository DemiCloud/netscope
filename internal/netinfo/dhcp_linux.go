//go:build linux

package netinfo

import (
	"context"
	"errors"
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// ListenDHCP captures DHCP traffic (UDP 67/68) with an AF_PACKET socket and
// a kernel BPF filter, streaming decoded events to out until ctx is
// cancelled. Every up, non-loopback interface is put in promiscuous mode for
// the lifetime of the capture. Requires CAP_NET_RAW.
func ListenDHCP(ctx context.Context, out chan<- DHCPEvent) error {
	fd, err := openDHCPSocket()
	if err != nil {
		return fmt.Errorf("dhcp listen: %w", err)
	}
	ifaces, _ := net.Interfaces()
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 || len(ifc.HardwareAddr) != 6 {
			continue
		}
		mreq := unix.PacketMreq{Ifindex: int32(ifc.Index), Type: unix.PACKET_MR_PROMISC}
		_ = unix.SetsockoptPacketMreq(fd, unix.SOL_PACKET, unix.PACKET_ADD_MEMBERSHIP, &mreq)
	}
	go readDHCPSocket(ctx, fd, out) // closing drops the promiscuous memberships
	return nil
}

// openDHCPProbe sends on one interface and streams what it receives to out
// until ctx is cancelled.
func openDHCPProbe(ctx context.Context, ifc net.Interface, out chan<- DHCPEvent) (func([]byte) error, error) {
	fd, err := openDHCPSocket()
	if err != nil {
		return nil, err
	}
	addr := &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_IP), Ifindex: ifc.Index}
	if err := unix.Bind(fd, addr); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("bind: %w", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		readDHCPSocket(ctx, fd, out)
	}()
	return func(payload []byte) error {
		select {
		case <-done: // the descriptor is closed and may be reused
			return net.ErrClosed
		default:
		}
		return unix.Sendto(fd, dhcpBroadcastFrame(ifc.HardwareAddr, payload), 0, addr)
	}, nil
}

// openDHCPSocket is an AF_PACKET socket that receives only DHCP.
func openDHCPSocket() (int, error) {
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, int(htons(unix.ETH_P_IP)))
	if err != nil {
		if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
			return -1, errors.New("needs root or CAP_NET_RAW")
		}
		return -1, err
	}
	prog := dhcpFilter()
	insns := make([]unix.SockFilter, len(prog))
	for i, r := range prog {
		insns[i] = unix.SockFilter{Code: r.Op, Jt: r.Jt, Jf: r.Jf, K: r.K}
	}
	fprog := unix.SockFprog{Len: uint16(len(insns)), Filter: &insns[0]}
	if err := unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &fprog); err != nil {
		unix.Close(fd)
		return -1, fmt.Errorf("attach filter: %w", err)
	}
	tv := unix.Timeval{Usec: 500000}
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)

	return fd, nil
}

// readDHCPSocket streams decoded messages until ctx is done, then closes fd.
func readDHCPSocket(ctx context.Context, fd int, out chan<- DHCPEvent) {
	defer unix.Close(fd)
	buf := make([]byte, 65536)
	for ctx.Err() == nil {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
				continue
			}
			return
		}
		if ev, ok := dhcpFromEthernet(buf[:n]); ok {
			select {
			case out <- ev:
			case <-ctx.Done():
				return
			}
		}
	}
}
