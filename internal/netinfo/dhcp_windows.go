//go:build windows

package netinfo

import (
	"context"
	"fmt"
	"net"
	"syscall"
	"unsafe"
)

// ---------------------------------------------------------------------------
// Raw capture via SIO_RCVALL promiscuous socket (requires elevation)
// ---------------------------------------------------------------------------

const (
	sioRcvall     = syscall.IOC_IN | syscall.IOC_VENDOR | 1 // 0x98000001
	rcvallOn      = uint32(1)
)

// ListenDHCP opens a promiscuous raw IP socket on the first non-loopback
// IPv4 interface and streams DHCPEvents to out until ctx is cancelled.
// Returns an error immediately if the socket cannot be opened (not elevated,
// or no suitable interface).
func ListenDHCP(ctx context.Context, out chan<- DHCPEvent) error {
	// Pick the local IPv4 address to bind the raw socket to.
	bindAddr, err := findBindAddr()
	if err != nil {
		return fmt.Errorf("dhcp listen: %w", err)
	}

	// Create raw IPv4 socket.
	s, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_IP)
	if err != nil {
		return fmt.Errorf("dhcp socket: %w", err)
	}

	sa := &syscall.SockaddrInet4{Port: 0}
	copy(sa.Addr[:], bindAddr.To4())
	if err := syscall.Bind(s, sa); err != nil {
		syscall.Closesocket(s)
		return fmt.Errorf("dhcp bind: %w", err)
	}

	// Enable promiscuous mode: receive all IP packets on this interface.
	flag := rcvallOn
	size := uint32(unsafe.Sizeof(flag))
	var returned uint32
	if err := syscall.WSAIoctl(s,
		sioRcvall,
		(*byte)(unsafe.Pointer(&flag)), size,
		nil, 0,
		&returned, nil, 0,
	); err != nil {
		syscall.Closesocket(s)
		return fmt.Errorf("dhcp SIO_RCVALL: %w", err)
	}

	go func() {
		defer syscall.Closesocket(s)
		buf := make([]byte, 65535)
		for {
			if ctx.Err() != nil {
				return
			}
			n, _, err := syscall.Recvfrom(s, buf, 0)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				continue
			}
			if evt, ok := parseDHCPPacket(buf[:n]); ok {
				select {
				case out <- evt:
				case <-ctx.Done():
					return
				}
			}
		}
	}()
	return nil
}

// findBindAddr returns the first non-loopback, non-link-local private IPv4
// address to bind the raw socket to.
func findBindAddr() (net.IP, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := iface.Addrs()
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			ip4 := ip.To4()
			if ip4 == nil {
				continue
			}
			if isPrivateIP(ip4) {
				return ip4, nil
			}
		}
	}
	return nil, fmt.Errorf("no suitable IPv4 interface found")
}
