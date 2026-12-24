package scan

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"

	crand "crypto/rand"
)

// Protocol-aware UDP service probes: DNS (53), NTP (123) and TFTP (69). Only
// these three well-known ports are probed; there is no generic UDP sweep. They
// run when banner grabbing is enabled and the scan is direct (UDP cannot cross
// the SOCKS5 proxy).

// udpProbePorts holds the target ports; tests point these at fake servers.
type udpProbePorts struct{ DNS, NTP, TFTP int }

var defaultUDPProbePorts = udpProbePorts{DNS: 53, NTP: 123, TFTP: 69}

const udpMaxResponse = 1500

// probeUDPServices runs the three probes in parallel and returns one
// PortService (Proto "udp") per protocol that answered.
func probeUDPServices(ctx context.Context, ip net.IP, timeout time.Duration) []PortService {
	return probeUDPServicesAt(ctx, ip, defaultUDPProbePorts, timeout)
}

func probeUDPServicesAt(ctx context.Context, ip net.IP, ports udpProbePorts, timeout time.Duration) []PortService {
	var wg sync.WaitGroup
	res := make([]*PortService, 3)
	run := func(i int, f func() *PortService) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res[i] = f()
		}()
	}
	run(0, func() *PortService { return probeDNSUDP(ctx, ip, ports.DNS, timeout) })
	run(1, func() *PortService { return probeNTPUDP(ctx, ip, ports.NTP, timeout) })
	run(2, func() *PortService { return probeTFTPUDP(ctx, ip, ports.TFTP, timeout) })
	wg.Wait()
	var out []PortService
	for _, p := range res {
		if p != nil {
			out = append(out, *p)
		}
	}
	return out
}

// udpExchange sends req over a connected UDP socket and returns the first
// datagram received. A connected socket also filters out other sources.
func udpExchange(ctx context.Context, ip net.IP, port int, req []byte, timeout time.Duration) ([]byte, error) {
	d := net.Dialer{Timeout: timeout}
	c, err := d.DialContext(ctx, "udp", net.JoinHostPort(ip.String(), strconv.Itoa(port)))
	if err != nil {
		return nil, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(timeout))
	if _, err := c.Write(req); err != nil {
		return nil, err
	}
	buf := make([]byte, udpMaxResponse)
	n, err := c.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func newUDPService(port int, name string) *PortService {
	return &PortService{
		ID: newPortServiceID(), Port: port, Proto: "udp", Name: name,
		Confidence: 90, Details: map[string]string{},
	}
}

func probeDNSUDP(ctx context.Context, ip net.IP, port int, timeout time.Duration) *PortService {
	var idb [2]byte
	if _, err := crand.Read(idb[:]); err != nil {
		return nil
	}
	id := uint16(idb[0])<<8 | uint16(idb[1])
	q, err := buildDNSQuery(id, "example.com")
	if err != nil {
		return nil
	}
	resp, err := udpExchange(ctx, ip, port, q, timeout)
	if err != nil {
		return nil
	}
	r, err := parseDNSResponse(resp, id)
	if err != nil {
		return nil
	}
	ps := newUDPService(port, "DNS")
	ps.Details["dns_recursion"] = strconv.FormatBool(r.RecursionAvailable)
	ps.Details["dns_rcode"] = strconv.Itoa(int(r.RCode))
	return ps
}

func probeNTPUDP(ctx context.Context, ip net.IP, port int, timeout time.Duration) *PortService {
	req, xmit, err := buildNTPRequest()
	if err != nil {
		return nil
	}
	resp, err := udpExchange(ctx, ip, port, req, timeout)
	if err != nil {
		return nil
	}
	r, err := parseNTPResponse(resp, xmit)
	if err != nil {
		return nil
	}
	ps := newUDPService(port, "NTP")
	ps.Version = strconv.Itoa(r.Version)
	ps.Details["ntp_version"] = strconv.Itoa(r.Version)
	ps.Details["ntp_stratum"] = strconv.Itoa(r.Stratum)
	if r.RefID != "" {
		ps.Details["ntp_refid"] = r.RefID
	}
	if r.KissCode {
		ps.Details["ntp_kiss"] = "true"
	}
	return ps
}

// probeTFTPUDP sends an RRQ for a random non-existent file. TFTP servers
// reply from a fresh ephemeral port (their transfer ID), so the socket is
// unconnected and replies are accepted from any port of the target IP.
func probeTFTPUDP(ctx context.Context, ip net.IP, port int, timeout time.Duration) *PortService {
	name, err := randomTFTPName()
	if err != nil {
		return nil
	}
	pc, err := net.ListenPacket("udp", ":0")
	if err != nil {
		return nil
	}
	defer pc.Close()
	_ = pc.SetDeadline(time.Now().Add(timeout))
	go func() { // abort the read on cancellation
		<-ctx.Done()
		_ = pc.SetDeadline(time.Unix(1, 0))
	}()
	dst := &net.UDPAddr{IP: ip, Port: port}
	if _, err := pc.WriteTo(buildTFTPRRQ(name), dst); err != nil {
		return nil
	}
	buf := make([]byte, udpMaxResponse)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return nil
		}
		ua, ok := from.(*net.UDPAddr)
		if !ok || !ua.IP.Equal(ip) {
			continue // not from the target; keep waiting until the deadline
		}
		r, err := parseTFTPResponse(buf[:n])
		if err != nil {
			return nil
		}
		ps := newUDPService(port, "TFTP")
		switch r.Opcode {
		case tftpOpError:
			ps.Details["tftp_error"] = fmt.Sprintf("%d %s", r.ErrCode, r.ErrMsg)
		case tftpOpData:
			// A server that hands out data for a random name serves anything
			// without authentication. Tell it to stop retransmitting.
			ps.Details["tftp_open"] = "true"
			_, _ = pc.WriteTo(buildTFTPError(), from)
		}
		return ps
	}
}
