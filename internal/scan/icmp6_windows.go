//go:build windows

package scan

import (
	"context"
	"encoding/binary"
	"net"
	"time"
	"unsafe"
)

var (
	procIcmp6CreateFile = modIphlpapi.NewProc("Icmp6CreateFile")
	procIcmp6SendEcho2  = modIphlpapi.NewProc("Icmp6SendEcho2")
)

const (
	afInet6          = 23
	sockaddrIn6Size  = 28
	icmp6ReplyStatus = 28 // offset of Status in ICMPV6_ECHO_REPLY (packed 26-byte address, then ULONG)
	icmp6ReplyRTT    = 32
	icmp6ReplyAddr   = 6 // offset of the 16-byte address inside IPV6_ADDRESS_EX
)

// sockaddrIn6 builds a SOCKADDR_IN6: family, port, flow info, address, scope.
func sockaddrIn6(ip net.IP, scope uint32) [sockaddrIn6Size]byte {
	var sa [sockaddrIn6Size]byte
	binary.LittleEndian.PutUint16(sa[0:], afInet6)
	copy(sa[8:24], ip.To16())
	binary.LittleEndian.PutUint32(sa[24:], scope)
	return sa
}

// icmp6Echo sends one ICMPv6 echo with the given hop limit through
// Icmp6SendEcho2, which needs no raw socket and no elevation. handled is
// false only when no ICMPv6 handle could be opened. from is nil on timeout.
func icmp6Echo(dst net.IP, zone string, hops int, timeout time.Duration) (from net.IP, rtt time.Duration, status uint32, handled bool) {
	h, _, _ := procIcmp6CreateFile.Call()
	if h == 0 || h == ^uintptr(0) {
		return nil, 0, 0, false
	}
	defer procIcmpCloseHandle.Call(h)

	var scope uint32
	if zone != "" {
		if ifc, err := net.InterfaceByName(zone); err == nil {
			scope = uint32(ifc.Index)
		}
	}
	src := sockaddrIn6(net.IPv6unspecified, 0)
	dstSA := sockaddrIn6(dst, scope)
	req := []byte("netscope")
	// ICMPV6_ECHO_REPLY (36 bytes) + request + 8 + IO_STATUS_BLOCK, with slack.
	reply := make([]byte, 128+len(req))
	var opt *ipOptionInformation
	if hops > 0 {
		opt = &ipOptionInformation{Ttl: uint8(hops)}
	}
	ms := uint32(timeout.Milliseconds())
	if ms == 0 {
		ms = 1000
	}
	start := time.Now()
	n, _, _ := procIcmp6SendEcho2.Call(
		h, 0, 0, 0,
		uintptr(unsafe.Pointer(&src[0])),
		uintptr(unsafe.Pointer(&dstSA[0])),
		uintptr(unsafe.Pointer(&req[0])),
		uintptr(len(req)),
		uintptr(unsafe.Pointer(opt)),
		uintptr(unsafe.Pointer(&reply[0])),
		uintptr(len(reply)),
		uintptr(ms),
	)
	rtt = time.Since(start)
	if n == 0 {
		return nil, 0, 0, true
	}
	from = net.IP(append([]byte(nil), reply[icmp6ReplyAddr:icmp6ReplyAddr+16]...))
	return from, rtt, binary.LittleEndian.Uint32(reply[icmp6ReplyStatus:]), true
}

// ping6Native pings through Icmp6SendEcho2, so IPv6 ping works without
// administrator rights.
func ping6Native(_ context.Context, ip net.IP, zone string, timeout time.Duration) (time.Duration, uint8, bool, bool) {
	from, rtt, status, handled := icmp6Echo(ip, zone, 0, timeout)
	if !handled {
		return 0, 0, false, false
	}
	return rtt, 0, from != nil && status == ipStatusSuccess, true
}

// icmp6TraceProbe is the Windows IPv6 traceroute prober.
func icmp6TraceProbe(ctx context.Context, dst net.IP, ttl int, timeout time.Duration) (net.IP, time.Duration, bool, error) {
	if ctx.Err() != nil {
		return nil, 0, false, nil
	}
	from, rtt, status, handled := icmp6Echo(dst, "", ttl, timeout)
	if !handled {
		return nil, 0, false, ErrTracePrivilege
	}
	if from == nil {
		return nil, 0, false, nil
	}
	switch status {
	case ipStatusSuccess:
		return from, rtt, true, nil
	case ipStatusTTLExpired:
		return from, rtt, false, nil
	case ipStatusDestNetUnreach, ipStatusDestHostUnreach, ipStatusDestProtUnreach, ipStatusDestPortUnreach:
		return from, rtt, true, nil
	}
	return nil, 0, false, nil
}
