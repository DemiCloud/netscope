//go:build windows

package scan

import (
	"context"
	"net"
	"time"
	"unsafe"
)

// IP_STATUS codes from ipexport.h that a TTL-limited echo can come back with.
const (
	ipStatusSuccess         = 0
	ipStatusDestNetUnreach  = 11002
	ipStatusDestHostUnreach = 11003
	ipStatusDestProtUnreach = 11004
	ipStatusDestPortUnreach = 11005
	ipStatusTTLExpired      = 11013
)

// ipOptionInformation mirrors IP_OPTION_INFORMATION (64-bit layout).
type ipOptionInformation struct {
	Ttl         uint8
	Tos         uint8
	Flags       uint8
	OptionsSize uint8
	_           [4]byte
	OptionsData uintptr
}

// newTraceProber returns the IcmpSendEcho prober: it needs no raw socket and
// no elevation, and the API reports the router that expired the TTL.
func newTraceProber() traceProber { return icmpTraceProbe }

func icmpTraceProbe(ctx context.Context, dst net.IP, ttl int, timeout time.Duration) (net.IP, time.Duration, bool, error) {
	if ctx.Err() != nil {
		return nil, 0, false, nil
	}
	ip4 := dst.To4()
	if ip4 == nil {
		return icmp6TraceProbe(ctx, dst, ttl, timeout)
	}
	h, _, _ := procIcmpCreateFile.Call()
	if h == 0 || h == ^uintptr(0) {
		return nil, 0, false, ErrTracePrivilege
	}
	defer procIcmpCloseHandle.Call(h)

	dest := uint32(ip4[0]) | uint32(ip4[1])<<8 | uint32(ip4[2])<<16 | uint32(ip4[3])<<24
	req := []byte("netscope")
	opt := ipOptionInformation{Ttl: uint8(ttl)}
	replyBuf := make([]byte, unsafe.Sizeof(icmpEchoReply{})+uintptr(len(req))+8+8)

	ms := uint32(timeout.Milliseconds())
	if ms == 0 {
		ms = 1500
	}
	start := time.Now()
	n, _, _ := procIcmpSendEcho.Call(
		h,
		uintptr(dest),
		uintptr(unsafe.Pointer(&req[0])),
		uintptr(len(req)),
		uintptr(unsafe.Pointer(&opt)),
		uintptr(unsafe.Pointer(&replyBuf[0])),
		uintptr(len(replyBuf)),
		uintptr(ms),
	)
	rtt := time.Since(start)
	if n == 0 {
		return nil, 0, false, nil // request timed out
	}
	reply := (*icmpEchoReply)(unsafe.Pointer(&replyBuf[0]))
	from := net.IPv4(byte(reply.Address), byte(reply.Address>>8), byte(reply.Address>>16), byte(reply.Address>>24))
	switch reply.Status {
	case ipStatusSuccess:
		return from, rtt, true, nil
	case ipStatusTTLExpired:
		return from, rtt, false, nil
	case ipStatusDestNetUnreach, ipStatusDestHostUnreach, ipStatusDestProtUnreach, ipStatusDestPortUnreach:
		return from, rtt, true, nil
	}
	return nil, 0, false, nil
}
