package scan

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

// Snapshots freeze the sensor's entity database so it can be compared with a
// later state: what appeared, disappeared or changed on the network. They live
// in the sensor's own history directory under a sanitised name; a client never
// supplies a path.

const snapshotDir = "snapshots"

// SnapshotInfo describes one saved snapshot.
type SnapshotInfo struct {
	Name  string    `json:"name"`
	Time  time.Time `json:"time"`
	Hosts int       `json:"hosts"`
}

// SnapshotChange is one difference between two entity databases.
type SnapshotChange struct {
	Kind   string   `json:"kind"` // "added", "removed" or "changed"
	IP     string   `json:"ip"`
	Name   string   `json:"name,omitempty"` // hostname, when known
	Detail []string `json:"detail,omitempty"`
}

// SnapshotDiff is the reply to "snapshot-diff": what changed from From to To.
// An empty To means the live database.
type SnapshotDiff struct {
	From, To string
	Changes  []SnapshotChange
}

// SnapshotList is the reply to "snapshot-list" and the other snapshot commands.
type SnapshotList struct {
	Snapshots []SnapshotInfo `json:"snapshots"`
}

type snapshotFile struct {
	SnapshotInfo
	Records []HostRecord `json:"records"`
}

var snapshotName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

var errNoStore = errors.New("snapshots need the sensor's history store, which is off")

func (e *Engine) snapshotPath(name string) (string, error) {
	if e.opts.HistoryDir == "" {
		return "", errNoStore
	}
	if !snapshotName.MatchString(name) {
		return "", fmt.Errorf("invalid snapshot name %q: use letters, digits, '.', '_' and '-' (64 at most)", name)
	}
	return filepath.Join(e.opts.HistoryDir, snapshotDir, name+".json"), nil
}

// snapshotSave stores the current entity database as name, replacing any
// snapshot of that name.
func (e *Engine) snapshotSave(name string, now time.Time) (SnapshotInfo, error) {
	path, err := e.snapshotPath(name)
	if err != nil {
		return SnapshotInfo{}, err
	}
	recs := e.hosts.snapshot()
	f := snapshotFile{SnapshotInfo: SnapshotInfo{Name: name, Time: now, Hosts: len(recs)}, Records: recs}
	b, err := json.Marshal(f)
	if err != nil {
		return SnapshotInfo{}, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return SnapshotInfo{}, err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return SnapshotInfo{}, err
	}
	return f.SnapshotInfo, os.Rename(tmp, path)
}

func (e *Engine) snapshotLoad(name string) (snapshotFile, error) {
	var f snapshotFile
	path, err := e.snapshotPath(name)
	if err != nil {
		return f, err
	}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return f, fmt.Errorf("no snapshot named %q", name)
	}
	if err != nil {
		return f, err
	}
	return f, json.Unmarshal(b, &f)
}

// snapshotList returns the saved snapshots, newest first.
func (e *Engine) snapshotList() []SnapshotInfo {
	out := []SnapshotInfo{}
	if e.opts.HistoryDir == "" {
		return out
	}
	ents, _ := os.ReadDir(filepath.Join(e.opts.HistoryDir, snapshotDir))
	for _, d := range ents {
		n, ok := strings.CutSuffix(d.Name(), ".json")
		if !ok {
			continue
		}
		if f, err := e.snapshotLoad(n); err == nil {
			out = append(out, f.SnapshotInfo)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Time.After(out[j].Time) })
	return out
}

func (e *Engine) snapshotDelete(name string) error {
	path, err := e.snapshotPath(name)
	if err != nil {
		return err
	}
	err = os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("no snapshot named %q", name)
	}
	return err
}

// snapshotDiff compares snapshot from with snapshot to, or with the live
// database when to is empty.
func (e *Engine) snapshotDiff(from, to string) (SnapshotDiff, error) {
	a, err := e.snapshotLoad(from)
	if err != nil {
		return SnapshotDiff{}, err
	}
	var cur []HostRecord
	if to == "" {
		cur = e.hosts.snapshot()
	} else {
		b, err := e.snapshotLoad(to)
		if err != nil {
			return SnapshotDiff{}, err
		}
		cur = b.Records
	}
	return SnapshotDiff{From: from, To: to, Changes: diffEntities(a.Records, cur)}, nil
}

// diffEntities lists what differs between two entity databases. Devices are
// matched by ID, or by address when a record has none, so a device that changed
// its IP or MAC is a change and not a removal plus an addition.
func diffEntities(old, cur []HostRecord) []SnapshotChange {
	key := func(r HostRecord) string {
		if r.ID != "" {
			return "id:" + r.ID
		}
		return "ip:" + r.IP
	}
	om := map[string]HostRecord{}
	for _, r := range old {
		om[key(r)] = r
	}
	var out []SnapshotChange
	seen := map[string]bool{}
	for _, c := range cur {
		k := key(c)
		seen[k] = true
		o, ok := om[k]
		if !ok {
			out = append(out, SnapshotChange{Kind: "added", IP: c.IP, Name: c.Hostname})
			continue
		}
		if d := entityDelta(o, c); len(d) > 0 {
			out = append(out, SnapshotChange{Kind: "changed", IP: c.IP, Name: c.Hostname, Detail: d})
		}
	}
	for _, o := range old {
		if !seen[key(o)] {
			out = append(out, SnapshotChange{Kind: "removed", IP: o.IP, Name: o.Hostname})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return ipBefore(out[i].IP, out[j].IP) })
	return out
}

func addrsOf(r HostRecord) []string {
	if len(r.Addrs) > 0 {
		return r.Addrs
	}
	return []string{r.IP}
}

func macsOf(r HostRecord) []string {
	if len(r.MACs) > 0 {
		return r.MACs
	}
	if m := normMAC(r.MAC); m != "" {
		return []string{m}
	}
	return nil
}

// entityDelta describes, field by field, how c differs from o.
func entityDelta(o, c HostRecord) []string {
	var d []string
	list := func(label string, a, b []string) {
		a, b = slices.Sorted(slices.Values(a)), slices.Sorted(slices.Values(b))
		if slices.Equal(a, b) {
			return
		}
		var add, del []string
		for _, x := range b {
			if !slices.Contains(a, x) {
				add = append(add, x)
			}
		}
		for _, x := range a {
			if !slices.Contains(b, x) {
				del = append(del, x)
			}
		}
		if len(add) > 0 {
			d = append(d, label+" added: "+strings.Join(add, ", "))
		}
		if len(del) > 0 {
			d = append(d, label+" removed: "+strings.Join(del, ", "))
		}
	}
	scalar := func(label, a, b string) {
		if a != b {
			d = append(d, fmt.Sprintf("%s: %s -> %s", label, dashIfEmpty(a), dashIfEmpty(b)))
		}
	}
	list("address", addrsOf(o), addrsOf(c))
	list("MAC", macsOf(o), macsOf(c))
	scalar("hostname", o.Hostname, c.Hostname)
	scalar("vendor", o.Vendor, c.Vendor)
	if o.OS != c.OS && o.OS != OSUnknown && c.OS != OSUnknown {
		scalar("OS", string(o.OS), string(c.OS))
	}
	scalar("type", o.Class, c.Class)
	scalar("segment", o.Subnet, c.Subnet)
	if o.Gateway != c.Gateway {
		d = append(d, fmt.Sprintf("gateway: %t -> %t", o.Gateway, c.Gateway))
	}
	var po, pc []string
	for _, p := range o.Ports {
		po = append(po, fmt.Sprint(p))
	}
	for _, p := range c.Ports {
		pc = append(pc, fmt.Sprint(p))
	}
	list("port", po, pc)
	svc := func(r HostRecord) []string {
		var s []string
		for _, x := range r.Services {
			s = append(s, x.Source+":"+x.Name)
		}
		return s
	}
	list("service", svc(o), svc(c))
	return d
}

func dashIfEmpty(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
