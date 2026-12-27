package scan

import (
	"crypto/rand"
	"encoding/hex"
	"net"
	"sort"
	"strings"
	"time"
)

// Host identity. A HostRecord is keyed by IP, but one device can own several
// addresses (a router with an interface per VLAN) and can change address or
// MAC (randomisation). Each record therefore carries a stable HostID, shared
// by every record the sensor believes belongs to the same device.
//
// The ID is decided by weighted identifiers seen at the record's address.
// Evidence above a threshold links records; weak evidence (a randomised MAC,
// a common DHCP name) never links them alone.

type identKind string

const (
	identWSD     identKind = "wsd"      // WS-Discovery endpoint UUID: unique per device
	identMAC     identKind = "mac"      // globally administered MAC
	identName    identKind = "name"     // DHCP client hostname: users rename, defaults collide
	identMACRand identKind = "mac-rand" // locally administered (randomised) MAC
	identMDNS    identKind = "mdns"     // mDNS service instance (type + name): unique on a link, answered with every address of one device
)

var identWeight = map[identKind]int{identWSD: 4, identMAC: 3, identMDNS: 3, identName: 2, identMACRand: 1}

// mergeScore is the combined weight of matching identifiers needed to treat
// two records as one device.
const mergeScore = 3

func mkIdent(k identKind, v string) string { return string(k) + ":" + v }

func kindOf(ident string) identKind {
	k, _, _ := strings.Cut(ident, ":")
	return identKind(k)
}

// exclusive reports whether a device has at most one identifier of this kind,
// so two different values prove two different devices.
func (k identKind) exclusive() bool { return k == identWSD }

// factIdents lists the identifiers one piece of evidence gives about its host.
func factIdents(f hostFact) []string {
	var out []string
	if mac := normMAC(f.mac); mac != "" {
		kind := identMAC
		if sharedMAC(mac) {
			kind = identMACRand // shared between devices: no better than a random one
		} else if hw, err := net.ParseMAC(mac); err == nil && len(hw) > 0 && hw[0]&0x02 != 0 {
			kind = identMACRand
		}
		out = append(out, mkIdent(kind, mac))
	}
	if f.source == "dhcp" && f.hostname != "" {
		out = append(out, mkIdent(identName, strings.ToLower(strings.TrimSpace(f.hostname))))
	}
	if f.mdns != "" {
		out = append(out, mkIdent(identMDNS, f.mdns))
	}
	if f.uuid != "" {
		out = append(out, mkIdent(identWSD, strings.ToLower(strings.TrimPrefix(strings.TrimSpace(f.uuid), "urn:uuid:"))))
	}
	return out
}

// sharedMAC reports a virtual MAC that several devices legitimately share
// (VRRP, HSRP), so it must not link hosts.
func sharedMAC(mac string) bool {
	for _, p := range []string{"00:00:5e:00:01:", "00:00:5e:00:02:", "00:00:0c:07:ac:", "00:00:0c:9f:f"} {
		if strings.HasPrefix(mac, p) {
			return true
		}
	}
	return false
}

// newHostID returns a fresh random identifier.
func newHostID() string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b[:])
}

// matchHost finds the device whose known identifiers best match ids. best is
// "" when no device reaches mergeScore. rival is non-empty when another
// device ties for the best score: an ambiguous match must not be merged.
func (t *hostTable) matchHost(self string, ids []string) (best, rival string) {
	score := map[string]int{}
	for _, id := range ids {
		for host := range t.byIdent[id] {
			score[host] += identWeight[kindOf(id)]
		}
	}
	top := 0
	hosts := make([]string, 0, len(score))
	for h := range score {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts) // deterministic ties
	for _, h := range hosts {
		if h == self || t.conflicts(h, ids) || t.separated(self, h) {
			continue
		}
		switch s := score[h]; {
		case s > top:
			best, rival, top = h, "", s
		case s == top && s > 0:
			rival = h
		}
	}
	if top < mergeScore {
		return "", ""
	}
	return best, rival
}

// conflicts reports whether the device holds an exclusive identifier with a
// different value than one in ids.
func (t *hostTable) conflicts(host string, ids []string) bool {
	for _, id := range ids {
		k := kindOf(id)
		if !k.exclusive() {
			continue
		}
		for have := range t.hostIdents[host] {
			if kindOf(have) == k && have != id {
				return true
			}
		}
	}
	return false
}

// bindIdents folds the identifiers seen at r's address into the identity
// index and reports whether r changed. A record without an ID joins the
// matching device or starts a new one. A record that learns evidence matching
// another device merges the two (the smaller ID wins, so the result does not
// depend on arrival order); an ambiguous match only sets MaybeSame.
func (t *hostTable) bindIdents(r *HostRecord, fresh []string) bool {
	t.initIdent()
	changed := false
	all := append(append([]string(nil), r.Idents...), fresh...)
	best, rival := t.matchHost(r.ID, all)
	if r.Manual {
		best, rival = "", "" // the user placed this address: evidence cannot move it
	}
	switch {
	case r.ID == "" && best != "" && rival == "":
		r.ID, r.Via, changed = best, t.shared(best, all), true
	case r.ID == "":
		r.ID, changed = newHostID(), true
		if best != "" {
			r.MaybeSame = best
		}
	case best != "" && rival == "":
		r.Via = t.shared(best, all)
		t.mergeHosts(r.ID, best)
		changed = true
	case best != "" && r.MaybeSame != best:
		r.MaybeSame, changed = best, true
	}
	if r.MaybeSame == "" && !r.Manual {
		if h := t.adjacentMAC(r.ID, all); h != "" {
			r.MaybeSame, changed = h, true
		}
	}
	for _, id := range fresh {
		if !containsStr(r.Idents, id) {
			r.Idents = append(r.Idents, id)
			sort.Strings(r.Idents)
			changed = true
		}
	}
	for _, id := range r.Idents {
		t.index(r.ID, id)
	}
	return changed
}

// adjacentMAC finds another device holding a globally administered MAC one
// step from one of ids: a laptop's Ethernet and Wi-Fi adapters, or a router's
// ports, are usually numbered consecutively from the same vendor block. That
// is a hint, not proof, so it only suggests the device (MaybeSame).
func (t *hostTable) adjacentMAC(self string, ids []string) string {
	best := ""
	for _, id := range ids {
		if kindOf(id) != identMAC {
			continue
		}
		hw, err := net.ParseMAC(strings.TrimPrefix(id, string(identMAC)+":"))
		if err != nil || len(hw) != 6 {
			continue
		}
		for _, d := range []int{-1, 1} {
			n := append(net.HardwareAddr(nil), hw...)
			v := int(n[5]) + d
			if v < 0 || v > 255 {
				continue // do not carry into the vendor-assigned bytes
			}
			n[5] = byte(v)
			for h := range t.byIdent[mkIdent(identMAC, n.String())] {
				if h == self || t.separated(self, h) || t.conflicts(h, ids) {
					continue
				}
				if best == "" || h < best {
					best = h
				}
			}
		}
	}
	return best
}

// shared lists the identifiers in ids that the device already holds: why a
// record was linked to it.
func (t *hostTable) shared(host string, ids []string) []string {
	var out []string
	for _, id := range ids {
		if t.hostIdents[host][id] {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

func (t *hostTable) initIdent() {
	if t.byIdent == nil {
		t.byIdent = map[string]map[string]bool{}
		t.hostIdents = map[string]map[string]bool{}
	}
}

func (t *hostTable) index(host, ident string) {
	if t.byIdent[ident] == nil {
		t.byIdent[ident] = map[string]bool{}
	}
	t.byIdent[ident][host] = true
	if t.hostIdents[host] == nil {
		t.hostIdents[host] = map[string]bool{}
	}
	t.hostIdents[host][ident] = true
}

// mergeHosts relabels every record of the larger HostID to the smaller one.
func (t *hostTable) mergeHosts(a, b string) {
	keep, drop := a, b
	if drop < keep {
		keep, drop = drop, keep
	}
	for _, r := range t.hosts {
		if r.ID == drop {
			r.ID = keep
		}
		if r.MaybeSame == drop {
			r.MaybeSame = keep
		}
	}
	for id := range t.hostIdents[drop] {
		t.index(keep, id)
		delete(t.byIdent[id], drop)
	}
	delete(t.hostIdents, drop)
}

// successor returns an IPv4 address of r's device that first appeared after r
// last gave evidence and is alive: the address r moved to. A router's other
// interfaces were known long before, so one going silent is not a move.
func (t *hostTable) successor(r *HostRecord, heard, now time.Time) string {
	if r.ID == "" {
		return ""
	}
	for ip, o := range t.hosts {
		st := t.state[ip]
		if o.ID == r.ID && ip != r.IP && isIPv4(ip) && st != nil && !st.gone &&
			now.Sub(st.heard) <= goneAfter && o.FirstSeen.After(heard.Add(-time.Minute)) {
			return ip
		}
	}
	return ""
}

// hasSibling reports whether another record
// already belongs to r's device, so a new address is an extra address of a
// known device and not a new device.
func (t *hostTable) hasSibling(r *HostRecord) bool {
	if r.ID == "" {
		return false
	}
	for ip, o := range t.hosts {
		if o.ID == r.ID && ip != r.IP {
			return true
		}
	}
	return false
}
