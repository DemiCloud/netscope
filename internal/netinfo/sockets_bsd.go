package netinfo

import (
	"regexp"
	"strconv"
	"strings"
)

// parseSockstat converts the output of `sockstat -46cls` (FreeBSD) into
// SocketEntry values. Columns:
//
//	USER COMMAND PID FD PROTO LOCAL ADDRESS FOREIGN ADDRESS [STATE]
//
// Unowned sockets print "?" for USER, COMMAND, PID and FD. Header and
// unparseable lines are skipped.
func parseSockstat(out string) []SocketEntry {
	var res []SocketEntry
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		// Locate PROTO; a COMMAND containing spaces shifts it right.
		pi := -1
		for i := 3; i < len(f); i++ {
			if sockstatProto.MatchString(f[i]) {
				pi = i
				break
			}
		}
		if pi < 0 || len(f) < pi+3 {
			continue
		}
		proto := strings.ToUpper(f[pi])
		v6 := strings.HasSuffix(proto, "6")
		isTCP := strings.HasPrefix(proto, "TCP")
		p := "UDP"
		if isTCP {
			p = "TCP"
		}
		if v6 {
			p += "6"
		}
		laddr, lport, ok := splitSockstatAddr(f[pi+1], v6)
		if !ok {
			continue
		}
		raddr, rport, _ := splitSockstatAddr(f[pi+2], v6)
		if f[pi+2] == "*:*" {
			raddr = ""
		}
		e := SocketEntry{
			Proto: p, LocalAddr: laddr, LocalPort: lport,
			RemoteAddr: raddr, RemotePort: rport,
		}
		if isTCP && len(f) > pi+3 {
			e.State = normalizeBSDTCPState(f[pi+3])
		}
		if f[pi-2] != "?" {
			if n, err := strconv.ParseUint(f[pi-2], 10, 32); err == nil {
				e.PID = uint32(n)
			}
			e.Process = strings.Join(f[1:pi-2], " ")
		}
		res = append(res, e)
	}
	return res
}

var sockstatProto = regexp.MustCompile(`^(tcp|udp)(4|6|46)$`)

// splitSockstatAddr splits "host:port" at the last colon. "*" is the
// wildcard address and "*" as a port means none (0).
func splitSockstatAddr(s string, v6 bool) (string, uint16, bool) {
	i := strings.LastIndexByte(s, ':')
	if i < 0 {
		return "", 0, false
	}
	host, ps := s[:i], s[i+1:]
	if host == "*" {
		host = "0.0.0.0"
		if v6 {
			host = "::"
		}
	}
	var port uint16
	if ps != "*" {
		n, err := strconv.ParseUint(ps, 10, 16)
		if err != nil {
			return "", 0, false
		}
		port = uint16(n)
	}
	return host, port, true
}

// normalizeBSDTCPState maps BSD state names to the names used on Linux.
func normalizeBSDTCPState(s string) string {
	switch s {
	case "FIN_WAIT_1":
		return "FIN_WAIT1"
	case "FIN_WAIT_2":
		return "FIN_WAIT2"
	case "SYN_RCVD":
		return "SYN_RECV"
	case "CLOSED":
		return "CLOSE"
	}
	return s
}
