package scan

import (
	"errors"
	"sort"
	"time"
)

// Manual host assignment. The matcher decides identity automatically; the
// user can overrule it. An override lives on the record it moved (Manual) and,
// for a separation, as Apart: the addresses it was split from. The matcher
// never moves a Manual record and never merges two devices an Apart entry
// separates. Both persist with the record.

var errUnknownHost = errors.New("unknown host")

// viaManual marks a link made by the user, not by evidence.
const viaManual = "manual"

// rebuildIndex recomputes the identifier index from the records.
func (t *hostTable) rebuildIndex() {
	t.byIdent, t.hostIdents = nil, nil
	t.initIdent()
	for _, r := range t.hosts {
		if r.ID == "" {
			continue
		}
		for _, id := range r.Idents {
			t.index(r.ID, id)
		}
	}
}

// separated reports whether the user split devices a and b: one holds an
// address the other was moved away from.
func (t *hostTable) separated(a, b string) bool {
	if a == "" || b == "" || a == b {
		return false
	}
	for _, r := range t.hosts {
		if r.ID != a && r.ID != b {
			continue
		}
		for _, ip := range r.Apart {
			if o := t.hosts[ip]; o != nil && (r.ID == a && o.ID == b || r.ID == b && o.ID == a) {
				return true
			}
		}
	}
	return false
}

// forgetApart removes every separation between the group of ids and itself or
// the other group, so a manual merge is not undone by an old split.
func (t *hostTable) forgetApart(ids ...string) {
	in := map[string]bool{}
	for _, id := range ids {
		in[id] = true
	}
	for _, r := range t.hosts {
		var keep []string
		for _, ip := range r.Apart {
			if o := t.hosts[ip]; o != nil && in[o.ID] && in[r.ID] {
				continue
			}
			keep = append(keep, ip)
		}
		r.Apart = keep
	}
}

func copyOf(r *HostRecord) HostRecord {
	c := *r
	c.Sources = append([]string(nil), r.Sources...)
	c.Idents = append([]string(nil), r.Idents...)
	c.Apart = append([]string(nil), r.Apart...)
	c.Via = append([]string(nil), r.Via...)
	c.Ports = append([]int(nil), r.Ports...)
	c.Services = append([]ServiceInfo(nil), r.Services...)
	if r.Banners != nil {
		c.Banners = make(map[int]string, len(r.Banners))
		for p, b := range r.Banners {
			c.Banners[p] = b
		}
	}
	return c
}

// recordsOf returns the entities of the devices holding the changed records
// and of the extra device IDs (devices that lost an address).
func (t *hostTable) recordsOf(m map[string]*HostRecord, ids ...string) []HostRecord {
	recs := make([]*HostRecord, 0, len(m))
	for _, r := range m {
		recs = append(recs, r)
	}
	return t.entitiesLocked(recs, ids...)
}

// merge joins the devices holding ipA and ipB into one, by hand. It returns
// the records that changed.
func (t *hostTable) merge(ipA, ipB string) ([]HostRecord, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	a, b := t.hosts[ipA], t.hosts[ipB]
	if a == nil || b == nil {
		return nil, errUnknownHost
	}
	changed := map[string]*HostRecord{}
	keep, drop := a.ID, b.ID
	if drop < keep {
		keep, drop = drop, keep
	}
	if keep != drop {
		t.forgetApart(keep, drop)
		for ip, r := range t.hosts {
			if r.ID == drop {
				r.ID = keep
				changed[ip] = r
			}
			if r.MaybeSame == drop || r.MaybeSame == keep {
				r.MaybeSame = ""
				changed[ip] = r
			}
		}
	}
	for _, r := range []*HostRecord{a, b} {
		r.Manual, r.Via = true, []string{viaManual}
		changed[r.IP] = r
	}
	t.rebuildIndex()
	return t.recordsOf(changed, keep, drop), nil
}

// move puts the address ip on the device holding toIP, or on a new device
// when toIP is empty, and separates it from the device it left.
func (t *hostTable) move(ip, toIP string) ([]HostRecord, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	r := t.hosts[ip]
	if r == nil {
		return nil, errUnknownHost
	}
	newID := ""
	if toIP == "" {
		newID = newHostID()
	} else {
		o := t.hosts[toIP]
		if o == nil {
			return nil, errUnknownHost
		}
		newID = o.ID
	}
	old := r.ID
	if newID == old {
		return nil, nil
	}
	for ip2, o := range t.hosts {
		switch {
		case o == r:
		case o.ID == old:
			r.Apart = append(r.Apart, ip2)
		case o.ID == newID: // joining this device lifts an old split from it
			r.Apart = removeStr(r.Apart, ip2)
		}
	}
	sort.Strings(r.Apart)
	r.ID, r.MaybeSame = newID, ""
	r.Manual, r.Via = true, []string{viaManual}
	t.rebuildIndex()
	return t.recordsOf(map[string]*HostRecord{ip: r}, old), nil
}

// clearOverride hands ip back to the matcher: it forgets the manual
// assignment and every split involving the address, then decides again.
func (t *hostTable) clearOverride(ip string) ([]HostRecord, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	r := t.hosts[ip]
	if r == nil {
		return nil, errUnknownHost
	}
	changed := map[string]*HostRecord{ip: r}
	oldID := r.ID
	for ip2, o := range t.hosts {
		if len(o.Apart) > 0 && containsStr(o.Apart, ip) {
			o.Apart = removeStr(o.Apart, ip)
			changed[ip2] = o
		}
	}
	r.Manual, r.Apart, r.Via, r.ID, r.MaybeSame = false, nil, nil, "", ""
	t.rebuildIndex()
	t.bindIdents(r, nil)
	return t.recordsOf(changed, oldID), nil
}

func removeStr(s []string, v string) []string {
	var out []string
	for _, x := range s {
		if x != v {
			out = append(out, x)
		}
	}
	return out
}

// hostEditEvent is the timeline event a manual command caused. Clearing an
// override is not one: the matcher's own decision then logs nothing.
func hostEditEvent(cmd ServiceCmd, recs []HostRecord, now time.Time) (HostEvent, bool) {
	if len(recs) == 0 {
		return HostEvent{}, false
	}
	ev := HostEvent{Time: now, IP: cmd.HostIP, Detail: "by user"}
	for _, r := range recs {
		if r.IP == cmd.HostIP {
			ev.MAC, ev.Hostname, ev.Vendor = normMAC(r.MAC), r.Hostname, r.Vendor
		}
	}
	switch cmd.Cmd {
	case "host-merge":
		ev.Kind, ev.Old, ev.New = EventHostMerged, cmd.HostIP, cmd.HostTo
	case "host-move":
		ev.Kind, ev.Old, ev.New = EventHostSplit, cmd.HostIP, cmd.HostTo
	default:
		return HostEvent{}, false
	}
	return ev, true
}

// hostEdit runs a manual identity command and returns the records it changed.
// It edits only the sensor's own database, never the host, so it is not a
// host change in the sense of EngineOptions.HostChangesAllowed.
func (e *Engine) hostEdit(cmd ServiceCmd) ([]HostRecord, error) {
	switch cmd.Cmd {
	case "host-merge":
		return e.hosts.merge(cmd.HostIP, cmd.HostTo)
	case "host-move":
		return e.hosts.move(cmd.HostIP, cmd.HostTo)
	case "host-clear-override":
		return e.hosts.clearOverride(cmd.HostIP)
	}
	return nil, errors.New("unknown command")
}
