//go:build windows

package netinfo

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"syscall"
	"unsafe"
)

// ---------------------------------------------------------------------------
// Raw capture via SIO_RCVALL promiscuous socket (requires elevation)
// ---------------------------------------------------------------------------

const (
	sioRcvall = syscall.IOC_IN | syscall.IOC_VENDOR | 1 // 0x98000001
	rcvallOn  = uint32(1)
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

	s, err := openRcvall(bindAddr)
	if err != nil {
		return fmt.Errorf("dhcp %w", err)
	}

	// Windows Firewall can drop an inbound broadcast before a raw socket sees
	// it when no socket owns the port. Owning the server port lets the
	// program's allow rule apply to client messages. Best effort: a DHCP
	// server on this machine already holds the port.
	dedup := &dhcpDedup{}
	emit := func(evt DHCPEvent) bool {
		if !dedup.first(evt) {
			return true
		}
		select {
		case out <- evt:
			return true
		case <-ctx.Done():
			return false
		}
	}
	if uc, err := net.ListenUDP("udp4", &net.UDPAddr{Port: dhcpBootpPort}); err == nil {
		context.AfterFunc(ctx, func() { uc.Close() })
		go func() {
			buf := make([]byte, 65535)
			for {
				n, from, err := uc.ReadFromUDP(buf)
				if err != nil {
					if ctx.Err() != nil {
						return
					}
					continue
				}
				evt, ok := parseDHCPPayload(buf[:n])
				if !ok {
					continue
				}
				evt.SrcIP = from.IP.String()
				if !emit(evt) {
					return
				}
			}
		}()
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
			if evt, ok := parseDHCPPacket(buf[:n]); ok && !emit(evt) {
				return
			}
		}
	}()
	return nil
}

// openRcvall opens a raw socket that receives every IPv4 packet of the
// interface holding addr.
func openRcvall(addr net.IP) (syscall.Handle, error) {
	s, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_IP)
	if err != nil {
		return 0, fmt.Errorf("socket: %w", err)
	}

	sa := &syscall.SockaddrInet4{Port: 0}
	copy(sa.Addr[:], addr.To4())
	if err := syscall.Bind(s, sa); err != nil {
		syscall.Closesocket(s)
		return 0, fmt.Errorf("bind: %w", err)
	}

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
		return 0, fmt.Errorf("SIO_RCVALL: %w", err)
	}
	return s, nil
}

// openDHCPProbe sends on one interface and streams what it receives to out
// until ctx is cancelled. Offers are read from a raw socket; the UDP socket
// on the client port sends, and lets the program's firewall rule admit them.
func openDHCPProbe(ctx context.Context, ifc net.Interface, out chan<- DHCPEvent) (func([]byte) error, error) {
	ip := interfaceIPv4(ifc)
	if ip == nil {
		return nil, fmt.Errorf("no IPv4 address")
	}
	raw, err := openRcvall(ip)
	if err != nil {
		return nil, err
	}
	// The DHCP client service holds the port, so ask to share it.
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = syscall.SetsockoptInt(syscall.Handle(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
		}); err != nil {
			return err
		}
		return serr
	}}
	pc, err := lc.ListenPacket(ctx, "udp4", net.JoinHostPort(ip.String(), strconv.Itoa(dhcpClientPort)))
	if err != nil {
		pc, err = lc.ListenPacket(ctx, "udp4", net.JoinHostPort(ip.String(), "0"))
	}
	if err != nil {
		syscall.Closesocket(raw)
		return nil, err
	}
	context.AfterFunc(ctx, func() {
		pc.Close()
		syscall.Closesocket(raw) // unblocks Recvfrom
	})
	go func() {
		buf := make([]byte, 65535)
		for ctx.Err() == nil {
			n, _, err := syscall.Recvfrom(raw, buf, 0)
			if err != nil {
				return
			}
			if ev, ok := parseDHCPPacket(buf[:n]); ok {
				select {
				case out <- ev:
				case <-ctx.Done():
					return
				}
			}
		}
	}()
	server := &net.UDPAddr{IP: net.IPv4bcast, Port: dhcpBootpPort}
	return func(payload []byte) error {
		_, err := pc.WriteTo(payload, server)
		return err
	}, nil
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
