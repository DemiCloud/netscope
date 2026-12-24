package scan

import (
	"net"
	"strconv"
	"strings"
)

// Filter is a parsed host filter: space-separated terms, all of which must
// hold (AND). A leading "-" negates a term. Terms of the form key:value are
// predicates (alive, open, vendor, os, host, mac, ip, service); anything else,
// including unknown keys, is free text left to the caller's text matcher.
type Filter struct {
	preds []predicate
	text  []string // free-text terms as typed (quotes and "-" kept)
}

type predicate struct {
	neg      bool
	key, val string // key lower-cased; val unquoted
	port     int    // open:<port>
	cidr     *net.IPNet
	b        bool // alive:<bool>
}

// ParseFilter splits q into predicates and free text. Double quotes group a
// term with spaces, e.g. vendor:"Acme Corp" or "web server".
func ParseFilter(q string) Filter {
	var f Filter
	for _, tok := range splitTerms(q) {
		body, neg := tok, false
		if len(body) > 1 && body[0] == '-' {
			body, neg = body[1:], true
		}
		if p, ok := parsePredicate(body, neg); ok {
			f.preds = append(f.preds, p)
			continue
		}
		f.text = append(f.text, tok)
	}
	return f
}

// splitTerms splits on whitespace, keeping double-quoted runs together.
func splitTerms(q string) []string {
	var out []string
	var cur strings.Builder
	inQ := false
	flush := func() {
		if cur.Len() > 0 {
			out = append(out, cur.String())
			cur.Reset()
		}
	}
	for _, r := range q {
		switch {
		case r == '"':
			inQ = !inQ
			cur.WriteRune(r)
		case (r == ' ' || r == '\t') && !inQ:
			flush()
		default:
			cur.WriteRune(r)
		}
	}
	flush()
	return out
}

func parsePredicate(s string, neg bool) (predicate, bool) {
	key, val, hasVal := strings.Cut(s, ":")
	key = strings.ToLower(key)
	val = strings.Trim(val, `"`)
	p := predicate{neg: neg, key: key, val: val, b: true}
	switch key {
	case "alive":
		if !hasVal {
			return p, true
		}
		switch strings.ToLower(val) {
		case "true", "yes", "1":
		case "false", "no", "0":
			p.b = false
		default:
			return p, false
		}
		return p, true
	case "open":
		n, err := strconv.Atoi(val)
		if err != nil || n < 1 || n > 65535 {
			return p, false
		}
		p.port = n
		return p, true
	case "ip":
		if val == "" {
			return p, false
		}
		if _, n, err := net.ParseCIDR(val); err == nil {
			p.cidr = n
		}
		return p, true
	case "vendor", "os", "host", "mac", "service":
		return p, val != ""
	}
	return p, false
}

// HasPredicates reports whether f has any key:value predicates.
func (f Filter) HasPredicates() bool { return len(f.preds) > 0 }

// Text is the free-text remainder of the query, for a plain text matcher.
func (f Filter) Text() string { return strings.Join(f.text, " ") }

// Match reports whether r satisfies every predicate. Free text is not
// considered; apply Text separately.
func (f Filter) Match(r Result) bool {
	for _, p := range f.preds {
		if p.match(r) == p.neg {
			return false
		}
	}
	return true
}

func containsFold(s, sub string) bool {
	return strings.Contains(strings.ToLower(s), strings.ToLower(sub))
}

func (p predicate) match(r Result) bool {
	switch p.key {
	case "alive":
		return r.Alive == p.b
	case "open":
		for _, o := range r.OpenPorts {
			if o == p.port {
				return true
			}
		}
		return false
	case "vendor":
		return containsFold(r.Vendor, p.val)
	case "os":
		return containsFold(string(r.OS), p.val)
	case "host":
		return containsFold(r.Hostname, p.val) || containsFold(r.NetBIOS, p.val)
	case "mac":
		norm := func(s string) string {
			return strings.NewReplacer(":", "", "-", "", ".", "").Replace(strings.ToLower(s))
		}
		return r.MAC != nil && strings.Contains(norm(r.MAC.String()), norm(p.val))
	case "ip":
		if r.IP == nil {
			return false
		}
		if p.cidr != nil {
			return p.cidr.Contains(r.IP)
		}
		return strings.HasPrefix(r.IP.String(), p.val)
	case "service":
		for _, s := range r.PortServices {
			if containsFold(s.Name, p.val) {
				return true
			}
		}
		for _, s := range r.Services {
			if containsFold(s.Name, p.val) || containsFold(s.Type, p.val) {
				return true
			}
		}
	}
	return false
}
