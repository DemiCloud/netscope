package scan

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// EventKind names a kind of change the sensor noticed on the network.
type EventKind string

const (
	EventNewDevice     EventKind = "new-device"
	EventDeviceGone    EventKind = "device-gone"
	EventDeviceBack    EventKind = "device-back"
	EventIPChanged     EventKind = "ip-changed"
	EventMACChanged    EventKind = "mac-changed"
	EventServiceUp     EventKind = "service-up"
	EventServiceDown   EventKind = "service-down"
	EventConfigChanged EventKind = "config-changed"
	EventHostMerged    EventKind = "host-merged" // two addresses became one device
	EventHostSplit     EventKind = "host-split"  // an address left its device
)

// HostEvent is one change the sensor observed. The sensor owns the log, so
// every client attached to it sees the same history.
type HostEvent struct {
	// ID increases strictly within one sensor; clients use it to drop
	// duplicates between a history query and the live stream.
	ID       uint64    `json:"id"`
	Time     time.Time `json:"time"`
	Kind     EventKind `json:"kind"`
	IP       string    `json:"ip,omitempty"`
	MAC      string    `json:"mac,omitempty"`
	Hostname string    `json:"hostname,omitempty"`
	Vendor   string    `json:"vendor,omitempty"`
	// Old and New carry the before and after of a change (address, MAC,
	// gateway). Port and Service describe a service event.
	Old     string `json:"old,omitempty"`
	New     string `json:"new,omitempty"`
	Port    int    `json:"port,omitempty"`
	Service string `json:"service,omitempty"`
	Detail  string `json:"detail,omitempty"`
}

const (
	maxEventRing = 50000
	eventsFile   = "events.jsonl"
	hostsFile    = "hosts.json"
	// DefaultRetention is how long a persisted event is kept.
	DefaultRetention = 90 * 24 * time.Hour
)

// eventLog is the sensor's change log: always an in-memory ring, and also an
// append-only JSON-lines file when a history directory is configured.
type eventLog struct {
	mu        sync.Mutex
	ring      []HostEvent
	last      uint64
	dir       string
	f         *os.File
	retention time.Duration
}

// newEventLog opens the log. An empty dir keeps it in memory only. Events
// older than retention are dropped (and removed from the file) on open.
func newEventLog(dir string, retention time.Duration) (*eventLog, error) {
	l := &eventLog{dir: dir, retention: retention}
	if l.retention <= 0 {
		l.retention = DefaultRetention
	}
	if dir == "" {
		return l, nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return l, err
	}
	path := filepath.Join(dir, eventsFile)
	cut := time.Now().Add(-l.retention)
	dropped := false
	if f, err := os.Open(path); err == nil {
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64*1024), 1<<20)
		for sc.Scan() {
			var ev HostEvent
			if json.Unmarshal(sc.Bytes(), &ev) != nil {
				dropped = true
				continue
			}
			if ev.Time.Before(cut) {
				dropped = true
				continue
			}
			l.ring = append(l.ring, ev)
			if ev.ID > l.last {
				l.last = ev.ID
			}
		}
		f.Close()
	}
	if len(l.ring) > maxEventRing {
		l.ring = append([]HostEvent(nil), l.ring[len(l.ring)-maxEventRing:]...)
		dropped = true
	}
	if dropped {
		if err := l.rewrite(path); err != nil {
			return l, err
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return l, err
	}
	l.f = f
	return l, nil
}

func (l *eventLog) rewrite(path string) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	enc := json.NewEncoder(w)
	for _, ev := range l.ring {
		_ = enc.Encode(ev)
	}
	if err := w.Flush(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// add stamps ev with an ID and, if unset, the current time, stores it and
// returns the stored copy.
func (l *eventLog) add(ev HostEvent) HostEvent {
	l.mu.Lock()
	defer l.mu.Unlock()
	if ev.Time.IsZero() {
		ev.Time = time.Now()
	}
	id := uint64(ev.Time.UnixNano())
	if id <= l.last {
		id = l.last + 1
	}
	ev.ID, l.last = id, id
	l.ring = append(l.ring, ev)
	if len(l.ring) > maxEventRing {
		l.ring = append([]HostEvent(nil), l.ring[len(l.ring)-maxEventRing:]...)
	}
	if l.f != nil {
		if b, err := json.Marshal(ev); err == nil {
			_, _ = l.f.Write(append(b, '\n'))
		}
	}
	return ev
}

// query returns the events at or after since (zero = all), oldest first,
// optionally limited to one address or MAC.
func (l *eventLog) query(since time.Time, ip, mac string) []HostEvent {
	mac = normMAC(mac)
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []HostEvent
	for _, ev := range l.ring {
		if ev.Time.Before(since) {
			continue
		}
		if ip != "" && ev.IP != ip && ev.Old != ip && ev.New != ip {
			continue
		}
		if mac != "" && normMAC(ev.MAC) != mac {
			continue
		}
		out = append(out, ev)
	}
	return out
}

func (l *eventLog) persistent() bool { return l.dir != "" }

func (l *eventLog) close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f != nil {
		l.f.Close()
		l.f = nil
	}
}

// normMAC lower-cases a MAC and uses colons, so that the spellings different
// OS tools produce compare equal. The zero and unset MACs normalise to "".
func normMAC(s string) string {
	s = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(s), "-", ":"))
	if s == "" || s == "<nil>" || s == "00:00:00:00:00:00" {
		return ""
	}
	return s
}

func isIPv4(s string) bool { return strings.Contains(s, ".") && !strings.Contains(s, ":") }

// ---------------------------------------------------------------------------
// Host snapshot persistence
// ---------------------------------------------------------------------------

type persistedHost struct {
	HostRecord
	Ports map[int]string `json:"ports,omitempty"`
	Known bool           `json:"ports_known,omitempty"`
	// OpenPorts persists HostRecord.Ports, which Ports above shadows.
	OpenPorts []int     `json:"open_ports,omitempty"`
	Heard     time.Time `json:"heard"`
	Gone      bool      `json:"gone,omitempty"`
}

type persistedState struct {
	Hosts []persistedHost    `json:"hosts"`
	Net   map[string]ifState `json:"net,omitempty"`
}

func loadState(dir string) (persistedState, bool) {
	var ps persistedState
	if dir == "" {
		return ps, false
	}
	b, err := os.ReadFile(filepath.Join(dir, hostsFile))
	if err != nil || json.Unmarshal(b, &ps) != nil {
		return persistedState{}, false
	}
	return ps, true
}

func saveState(dir string, ps persistedState) error {
	if dir == "" {
		return nil
	}
	sort.Slice(ps.Hosts, func(i, j int) bool { return ps.Hosts[i].IP < ps.Hosts[j].IP })
	b, err := json.Marshal(ps)
	if err != nil {
		return err
	}
	path := filepath.Join(dir, hostsFile)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
