package scan

import (
	"bufio"
	"bytes"
	"context"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	ssdpMulticast = "239.255.255.250:1900"
	ssdpMSearch   = "M-SEARCH * HTTP/1.1\r\n" +
		"HOST: 239.255.255.250:1900\r\n" +
		"MAN: \"ssdp:discover\"\r\n" +
		"MX: 3\r\n" +
		"ST: ssdp:all\r\n\r\n"
)

// discoverSSDP sends an SSDP M-SEARCH and collects UPnP device responses
// for the duration of timeout. Returns a map of IPv4 string → []ServiceInfo.
func discoverSSDP(ctx context.Context, timeout time.Duration) map[string][]ServiceInfo {
	results := make(map[string][]ServiceInfo)
	streamSSDP(ctx, timeout, func(ip net.IP, svc ServiceInfo) {
		results[ip.String()] = append(results[ip.String()], svc)
	})
	return results
}

// streamSSDP sends an SSDP M-SEARCH and calls cb for each unique UPnP device
// response received before timeout expires or ctx is cancelled.
// cb is called from the same goroutine — callers must not block.
func streamSSDP(ctx context.Context, timeout time.Duration, cb func(net.IP, ServiceInfo)) {
	var mu sync.Mutex
	guarded := func(ip net.IP, svc ServiceInfo) {
		mu.Lock()
		defer mu.Unlock()
		cb(ip, svc)
	}
	done := make(chan struct{})
	go func() { // IPv6: the same search to ff02::c on every link
		defer close(done)
		if c := openV6Search(ssdpGroup6, 1900, ssdpMSearch); c != nil {
			defer c.Close()
			c.SetDeadline(time.Now().Add(timeout))
			ssdpRead(ctx, c, guarded)
		}
	}()
	streamSSDP4(ctx, timeout, guarded)
	<-done
}

func streamSSDP4(ctx context.Context, timeout time.Duration, cb func(net.IP, ServiceInfo)) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return
	}
	defer conn.Close()

	conn.SetDeadline(time.Now().Add(timeout))

	dst, err := net.ResolveUDPAddr("udp4", ssdpMulticast)
	if err != nil {
		return
	}
	if _, err := conn.WriteTo([]byte(ssdpMSearch), dst); err != nil {
		return
	}

	ssdpRead(ctx, conn, cb)
}

// ssdpRead reads SSDP responses from conn until its deadline or ctx ends.
func ssdpRead(ctx context.Context, conn *net.UDPConn, cb func(net.IP, ServiceInfo)) {
	seen := make(map[string]bool)
	buf := make([]byte, 4096)

	for {
		if ctx.Err() != nil {
			break
		}
		n, addr, err := conn.ReadFrom(buf)
		if err != nil {
			break
		}

		headers := parseSSDPResponse(buf[:n])
		if headers == nil {
			continue
		}

		ip := addrToIP(addr)
		if ip == nil {
			continue
		}

		// Deduplicate by IP + USN
		key := ip.String() + headers["usn"]
		if seen[key] {
			continue
		}
		seen[key] = true

		details := []string{}
		var locationPort int
		if loc := headers["location"]; loc != "" {
			details = append(details, "location:"+loc)
			if u, err := url.Parse(loc); err == nil {
				if _, portStr, err := net.SplitHostPort(u.Host); err == nil {
					if p, _ := strconv.Atoi(portStr); p > 0 {
						locationPort = p
					}
				}
			}
		}
		if server := headers["server"]; server != "" {
			details = append(details, "server:"+server)
		}

		cb(ip, ServiceInfo{
			Source:  "ssdp",
			Name:    headers["server"],
			Type:    headers["st"],
			Port:    locationPort,
			Details: details,
		})
	}
}

// parseSSDPResponse parses an HTTP-like SSDP response into a header map.
// Returns nil if the first line isn't an HTTP 200 OK.
func parseSSDPResponse(data []byte) map[string]string {
	scanner := bufio.NewScanner(bytes.NewReader(data))
	if !scanner.Scan() {
		return nil
	}
	if !strings.HasPrefix(scanner.Text(), "HTTP/") {
		return nil
	}

	headers := make(map[string]string)
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			break
		}
		parts := strings.SplitN(line, ":", 2)
		if len(parts) == 2 {
			headers[strings.ToLower(strings.TrimSpace(parts[0]))] = strings.TrimSpace(parts[1])
		}
	}
	return headers
}

func addrToIP(addr net.Addr) net.IP {
	switch a := addr.(type) {
	case *net.UDPAddr:
		return ipOf(a.IP)
	case *net.TCPAddr:
		return ipOf(a.IP)
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return nil
	}
	return ipOf(net.ParseIP(host))
}

// ipOf returns ip as 4 bytes when it is IPv4, else unchanged (nil stays nil).
func ipOf(ip net.IP) net.IP {
	if v4 := ip.To4(); v4 != nil {
		return v4
	}
	return ip
}
