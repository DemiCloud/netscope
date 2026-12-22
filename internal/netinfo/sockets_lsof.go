package netinfo

import (
	"net"
	"strconv"
	"strings"
)

// parseLsofFields converts `lsof -nP -i -FpcPtnT` (field output) into
// SocketEntry values. Each line is one field: p=pid, c=command (starts a
// process set), t=type (IPv4/IPv6), P=protocol, n=name, TST=TCP state; a
// new `t` line starts a new file set.
func parseLsofFields(out string) []SocketEntry {
	var res []SocketEntry
	var pid uint32
	var proc string
	var cur *SocketEntry
	var v6 bool
	flush := func() {
		if cur != nil && cur.LocalAddr != "" {
			res = append(res, *cur)
		}
		cur = nil
	}
	for _, line := range strings.Split(out, "\n") {
		if len(line) < 2 {
			continue
		}
		val := line[1:]
		switch line[0] {
		case 'p':
			flush()
			n, _ := strconv.ParseUint(val, 10, 32)
			pid, proc = uint32(n), ""
		case 'c':
			proc = val
		case 't':
			flush()
			v6 = val == "IPv6"
			cur = &SocketEntry{PID: pid, Process: proc}
		case 'P':
			if cur != nil {
				p := strings.ToUpper(val)
				if v6 {
					p += "6"
				}
				cur.Proto = p
			}
		case 'n':
			if cur != nil {
				local, remote, _ := strings.Cut(val, "->")
				cur.LocalAddr, cur.LocalPort = splitLsofAddr(local, v6)
				cur.RemoteAddr, cur.RemotePort = splitLsofAddr(remote, v6)
			}
		case 'T':
			if cur != nil {
				if st, ok := strings.CutPrefix(val, "ST="); ok {
					cur.State = normalizeBSDTCPState(st)
				}
			}
		}
	}
	flush()
	// Drop non-TCP/UDP sockets (e.g. a protocol field we could not read).
	out2 := res[:0]
	for _, e := range res {
		if strings.HasPrefix(e.Proto, "TCP") || strings.HasPrefix(e.Proto, "UDP") {
			out2 = append(out2, e)
		}
	}
	return out2
}

// splitLsofAddr splits "host:port", "[v6]:port" or "*:port". The wildcard
// host becomes the unspecified address. Empty input yields ("", 0).
func splitLsofAddr(s string, v6 bool) (string, uint16) {
	if s == "" {
		return "", 0
	}
	i := strings.LastIndexByte(s, ':')
	if i < 0 {
		return s, 0
	}
	host, ps := strings.Trim(s[:i], "[]"), s[i+1:]
	if host == "*" {
		host = "0.0.0.0"
		if v6 {
			host = "::"
		}
	} else if net.ParseIP(host) == nil {
		host = s[:i]
	}
	n, _ := strconv.ParseUint(ps, 10, 16)
	return host, uint16(n)
}
