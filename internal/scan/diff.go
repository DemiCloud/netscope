package scan

import (
	"bytes"
	"fmt"
	"net"
	"sort"
)

// ChangeKind classifies one difference between two scans.
type ChangeKind string

const (
	ChangeNewHost         ChangeKind = "new host"
	ChangeHostGone        ChangeKind = "host gone"
	ChangePortOpened      ChangeKind = "port opened"
	ChangePortClosed      ChangeKind = "port closed"
	ChangeMACChanged      ChangeKind = "MAC changed"
	ChangeOSChanged       ChangeKind = "OS changed"
	ChangeServiceChanged  ChangeKind = "service changed"
	osChangeMinConfidence            = 50
)

// Change is one difference between two scans of the same host.
type Change struct {
	IP       net.IP
	Kind     ChangeKind
	Old, New string
	Port     int // 0 unless the change concerns a port
}

// Detail is a short human-readable description of the change.
func (c Change) Detail() string {
	switch c.Kind {
	case ChangePortOpened:
		return fmt.Sprintf("Port %d opened", c.Port)
	case ChangePortClosed:
		return fmt.Sprintf("Port %d closed", c.Port)
	case ChangeMACChanged:
		return fmt.Sprintf("MAC %s -> %s", c.Old, c.New)
	case ChangeOSChanged:
		return fmt.Sprintf("OS %s -> %s", c.Old, c.New)
	case ChangeServiceChanged:
		return fmt.Sprintf("Port %d: %s -> %s", c.Port, c.Old, c.New)
	}
	return string(c.Kind)
}

func (c Change) String() string { return fmt.Sprintf("%s: %s", c.IP, c.Detail()) }

// Diff compares two scans and lists what changed. Partial results are
// ignored, and a host counts as present only when Alive.
func Diff(prev, cur []Result) []Change {
	index := func(rs []Result) map[string]Result {
		m := map[string]Result{}
		for _, r := range rs {
			if r.Partial || !r.Alive || r.IP == nil {
				continue
			}
			m[r.IP.String()] = r
		}
		return m
	}
	p, c := index(prev), index(cur)
	var out []Change
	for k, r := range c {
		o, ok := p[k]
		if !ok {
			out = append(out, Change{IP: r.IP, Kind: ChangeNewHost})
			continue
		}
		out = append(out, diffHost(o, r)...)
	}
	for k, o := range p {
		if _, ok := c[k]; !ok {
			out = append(out, Change{IP: o.IP, Kind: ChangeHostGone})
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if d := cmpIP(out[i].IP, out[j].IP); d != 0 {
			return d < 0
		}
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].Port < out[j].Port
	})
	return out
}

func cmpIP(a, b net.IP) int {
	if a4, b4 := a.To4(), b.To4(); a4 != nil && b4 != nil {
		a, b = a4, b4
	}
	return bytes.Compare(a, b)
}

func diffHost(o, n Result) []Change {
	var out []Change
	add := func(k ChangeKind, old, nw string, port int) {
		out = append(out, Change{IP: n.IP, Kind: k, Old: old, New: nw, Port: port})
	}
	oldPorts, newPorts := map[int]bool{}, map[int]bool{}
	for _, p := range o.OpenPorts {
		oldPorts[p] = true
	}
	for _, p := range n.OpenPorts {
		newPorts[p] = true
	}
	for p := range newPorts {
		if !oldPorts[p] {
			add(ChangePortOpened, "", "", p)
		}
	}
	for p := range oldPorts {
		if !newPorts[p] {
			add(ChangePortClosed, "", "", p)
		}
	}
	if len(o.MAC) > 0 && len(n.MAC) > 0 && !bytes.Equal(o.MAC, n.MAC) {
		add(ChangeMACChanged, o.MAC.String(), n.MAC.String(), 0)
	}
	if o.OS != n.OS && o.OSConfidence >= osChangeMinConfidence && n.OSConfidence >= osChangeMinConfidence {
		add(ChangeOSChanged, string(o.OS), string(n.OS), 0)
	}
	type svcKey struct {
		port  int
		proto string
	}
	oldSvc := map[svcKey]string{}
	for _, s := range o.PortServices {
		oldSvc[svcKey{s.Port, s.Proto}] = serviceIdentity(s)
	}
	for _, s := range n.PortServices {
		if old, ok := oldSvc[svcKey{s.Port, s.Proto}]; ok {
			if cur := serviceIdentity(s); old != cur {
				add(ChangeServiceChanged, old, cur, s.Port)
			}
		}
	}
	return out
}

// serviceIdentity is the name, version and banner that identify a service.
func serviceIdentity(s PortService) string {
	id := s.Name
	if s.Version != "" {
		id += " " + s.Version
	}
	if id == "" {
		id = s.Banner
	}
	return id
}

// Summarize renders a one-line tally such as "2 new, 1 gone, 3 changed".
func Summarize(cs []Change) string {
	var nw, gone, ch int
	for _, c := range cs {
		switch c.Kind {
		case ChangeNewHost:
			nw++
		case ChangeHostGone:
			gone++
		default:
			ch++
		}
	}
	var parts []string
	if nw > 0 {
		parts = append(parts, fmt.Sprintf("%d new", nw))
	}
	if gone > 0 {
		parts = append(parts, fmt.Sprintf("%d gone", gone))
	}
	if ch > 0 {
		parts = append(parts, fmt.Sprintf("%d changed", ch))
	}
	if len(parts) == 0 {
		return "no changes"
	}
	s := parts[0]
	for _, p := range parts[1:] {
		s += ", " + p
	}
	return s
}
