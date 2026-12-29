package netinfo

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"sync"
	"time"
)

const (
	// dhcpTestWait is how long TestDHCP collects offers.
	dhcpTestWait = 4 * time.Second
	// dhcpTestResend repeats the DISCOVER once, in case it was lost.
	dhcpTestResend = 1500 * time.Millisecond
	// bootpMinLen is the smallest BOOTP message some servers accept (RFC 1542 2.1).
	bootpMinLen = 300
)

// TestDHCP broadcasts a DHCPDISCOVER on every up IPv4 Ethernet interface and
// calls found once for each server (and relay) that offers an address. No
// DHCPREQUEST is sent, so no lease is taken. A server on this machine is not
// seen, since its interfaces do not receive what they send.
func TestDHCP(ctx context.Context, found func(DHCPEvent)) error {
	ifaces, err := net.Interfaces()
	if err != nil {
		return fmt.Errorf("dhcp test: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, dhcpTestWait)
	defer cancel()

	var (
		wg      sync.WaitGroup
		mu      sync.Mutex // serialises found, probed and lastErr
		probed  int
		lastErr error
	)
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 ||
			ifc.Flags&net.FlagBroadcast == 0 || len(ifc.HardwareAddr) != 6 || !hasIPv4(ifc) {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := probeDHCP(ctx, ifc, func(ev DHCPEvent) {
				mu.Lock()
				defer mu.Unlock()
				found(ev)
			})
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				lastErr = fmt.Errorf("%s: %w", ifc.Name, err)
				return
			}
			probed++
		}()
	}
	wg.Wait()
	switch {
	case probed > 0:
		return nil
	case lastErr != nil:
		return fmt.Errorf("dhcp test: %w", lastErr)
	}
	return errors.New("dhcp test: no suitable IPv4 Ethernet interface found")
}

// probeDHCP runs the test on one interface until ctx is done.
func probeDHCP(ctx context.Context, ifc net.Interface, found func(DHCPEvent)) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	in := make(chan DHCPEvent, 16)
	send, err := openDHCPProbe(ctx, ifc, in)
	if err != nil {
		return err
	}
	offers := dhcpOffers{xid: rand.Uint32(), mac: ifc.HardwareAddr.String(), iface: ifc.Name}
	discover := dhcpDiscover(ifc.HardwareAddr, offers.xid)
	if err := send(discover); err != nil {
		return err
	}
	resend := time.After(dhcpTestResend)
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-resend:
			_ = send(discover)
		case ev := <-in:
			if ev, ok := offers.accept(ev); ok {
				found(ev)
			}
		}
	}
}

// dhcpOffers picks the answers to one DISCOVER out of captured DHCP traffic.
type dhcpOffers struct {
	xid        uint32
	mac, iface string
	seen       map[[2]string]bool // server, relay
}

func (o *dhcpOffers) accept(ev DHCPEvent) (DHCPEvent, bool) {
	if ev.Type != DHCPOffer || ev.XID != o.xid || ev.ClientMAC != o.mac {
		return ev, false
	}
	if ev.ServerIP == "" {
		ev.ServerIP = ev.SrcIP
	}
	k := [2]string{ev.ServerIP, ev.Relay}
	if o.seen[k] {
		return ev, false
	}
	if o.seen == nil {
		o.seen = map[[2]string]bool{}
	}
	o.seen[k] = true
	ev.Iface = o.iface
	return ev, true
}

// dhcpDiscover builds a DHCPDISCOVER payload (RFC 2131 4.4.1). The broadcast
// flag asks for an answer that needs no address to receive.
func dhcpDiscover(mac net.HardwareAddr, xid uint32) []byte {
	p := make([]byte, bootpMinLen)
	p[0], p[1], p[2] = 1, 1, 6 // BOOTREQUEST, Ethernet, address length
	binary.BigEndian.PutUint32(p[4:], xid)
	p[10] = 0x80 // broadcast flag
	copy(p[28:], mac)
	binary.BigEndian.PutUint32(p[236:], dhcpMagic)
	opts := []byte{53, 1, byte(DHCPDiscover), 61, 7, 1}
	opts = append(opts, mac...)
	opts = append(opts, 55, 4, 1, 3, 6, 51, 255) // mask, router, DNS, lease time
	copy(p[240:], opts)
	return p
}

// dhcpBroadcastFrame wraps a client message in UDP, IPv4 (0.0.0.0 to
// 255.255.255.255) and Ethernet headers.
func dhcpBroadcastFrame(mac net.HardwareAddr, payload []byte) []byte {
	udpLen := udpHeaderLen + len(payload)
	f := make([]byte, etherHeaderLen+ipHeaderMinLen+udpLen)
	copy(f, []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	copy(f[6:], mac)
	binary.BigEndian.PutUint16(f[12:], etherTypeIPv4)

	ip := f[etherHeaderLen:]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:], uint16(ipHeaderMinLen+udpLen))
	ip[8], ip[9] = 64, ipProtoUDP
	copy(ip[16:], net.IPv4bcast.To4())
	binary.BigEndian.PutUint16(ip[10:], inetChecksum(0, ip[:ipHeaderMinLen]))

	udp := ip[ipHeaderMinLen:]
	binary.BigEndian.PutUint16(udp[0:], dhcpClientPort)
	binary.BigEndian.PutUint16(udp[2:], dhcpBootpPort)
	binary.BigEndian.PutUint16(udp[4:], uint16(udpLen))
	copy(udp[udpHeaderLen:], payload)
	// The pseudo-header is the addresses, the protocol and the UDP length.
	sum := uint32(ipProtoUDP) + uint32(udpLen)
	for i := 12; i < ipHeaderMinLen; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(ip[i:]))
	}
	c := inetChecksum(sum, udp)
	if c == 0 {
		c = 0xffff // zero means "no checksum" (RFC 768)
	}
	binary.BigEndian.PutUint16(udp[6:], c)
	return f
}

// inetChecksum is the Internet checksum (RFC 1071) of b, starting from sum.
func inetChecksum(sum uint32, b []byte) uint16 {
	for ; len(b) > 1; b = b[2:] {
		sum += uint32(binary.BigEndian.Uint16(b))
	}
	if len(b) == 1 {
		sum += uint32(b[0]) << 8
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return ^uint16(sum)
}

func hasIPv4(ifc net.Interface) bool { return interfaceIPv4(ifc) != nil }

func interfaceIPv4(ifc net.Interface) net.IP {
	addrs, _ := ifc.Addrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil {
			return n.IP.To4()
		}
	}
	return nil
}
