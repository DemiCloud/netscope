package scan

import (
	"net/netip"
	"slices"
	"sort"
)

// An entity is the device-level view of the host table: one record per
// device (HostRecord.ID), carrying every address and MAC attached to it and
// the best of what every source said. The table itself stays per-address;
// everything sent to a client is the entity view, so front-ends only draw it.

// ipBefore orders addresses numerically, falling back to text.
func ipBefore(a, b string) bool {
	pa, ea := netip.ParseAddr(a)
	pb, eb := netip.ParseAddr(b)
	if ea != nil || eb != nil {
		return a < b
	}
	return pa.Less(pb)
}

// entityLocked returns the merged record of the device r belongs to, keyed by
// its lowest address. The caller holds t.mu.
func (t *hostTable) entityLocked(r *HostRecord) HostRecord {
	group := []*HostRecord{r}
	if r.ID != "" {
		group = group[:0]
		for _, o := range t.hosts {
			if o.ID == r.ID {
				group = append(group, o)
			}
		}
	}
	sort.Slice(group, func(i, j int) bool { return ipBefore(group[i].IP, group[j].IP) })
	e := copyOf(group[0])
	e.Addrs, e.MACs, e.Ifaces = nil, nil, nil
	for _, o := range group {
		e.Addrs = append(e.Addrs, o.IP)
		if m := normMAC(o.MAC); m != "" && !slices.Contains(e.MACs, m) {
			e.MACs = append(e.MACs, m)
		}
		if e.MAC == "" {
			e.MAC = o.MAC
		}
		if e.Vendor == "" {
			e.Vendor = o.Vendor
		}
		if e.Hostname == "" {
			e.Hostname = o.Hostname
		}
		if e.OS == OSUnknown || o.OSConfidence > e.OSConfidence {
			if o.OS != OSUnknown {
				e.OS, e.OSConfidence = o.OS, o.OSConfidence
			}
		}
		if o.Class != "" && (e.Class == "" || (e.ClassInferred && !o.ClassInferred)) {
			e.Class, e.ClassInferred = o.Class, o.ClassInferred
		}
		if o.Iface != "" && !slices.Contains(e.Ifaces, o.Iface) {
			e.Ifaces = append(e.Ifaces, o.Iface)
		}
		if e.Iface == "" {
			e.Iface, e.Subnet, e.VLAN = o.Iface, o.Subnet, o.VLAN
		}
		e.Gateway = e.Gateway || o.Gateway
		e.Alive = e.Alive || o.Alive
		e.Manual = e.Manual || o.Manual
		if e.MaybeSame == "" {
			e.MaybeSame = o.MaybeSame
		}
		for _, p := range o.Ports {
			if !slices.Contains(e.Ports, p) {
				e.Ports = append(e.Ports, p)
			}
		}
		for p, b := range o.Banners {
			if e.Banners == nil {
				e.Banners = map[int]string{}
			}
			if _, ok := e.Banners[p]; !ok {
				e.Banners[p] = b
			}
		}
		for _, sv := range o.Services {
			if !slices.ContainsFunc(e.Services, func(x ServiceInfo) bool {
				return x.Source == sv.Source && x.Name == sv.Name && x.Type == sv.Type && x.Port == sv.Port
			}) {
				e.Services = append(e.Services, sv)
			}
		}
		for _, s := range o.Sources {
			if !containsStr(e.Sources, s) {
				e.Sources = append(e.Sources, s)
			}
		}
		if o.FirstSeen.Before(e.FirstSeen) {
			e.FirstSeen = o.FirstSeen
		}
		if o.LastSeen.After(e.LastSeen) {
			e.LastSeen = o.LastSeen
		}
	}
	sort.Ints(e.Ports)
	sort.Strings(e.Sources)
	return e
}

// entitiesLocked returns the entity of each device that holds one of recs or
// one of the extra IDs, once each, ordered by address.
func (t *hostTable) entitiesLocked(recs []*HostRecord, ids ...string) []HostRecord {
	seen := map[string]bool{}
	var out []HostRecord
	add := func(r *HostRecord) {
		if r.ID != "" {
			if seen[r.ID] {
				return
			}
			seen[r.ID] = true
		}
		out = append(out, t.entityLocked(r))
	}
	for _, r := range recs {
		add(r)
	}
	for _, id := range ids {
		if id == "" || seen[id] {
			continue
		}
		for _, o := range t.hosts {
			if o.ID == id {
				add(o)
				break
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return ipBefore(out[i].IP, out[j].IP) })
	return out
}
