package scan

import "strings"

// SensorStatus is a read-only snapshot of a running sensor, served on its
// status socket without attaching (and so without displacing the client).
type SensorStatus struct {
	AppVersion   string `json:"app_version"`
	ProtoVersion int    `json:"proto_version"`
	Hostname     string `json:"hostname"`
	OS           string `json:"os"`
	Arch         string `json:"arch"`
	Elevated     bool   `json:"elevated"`
	StartedAt    int64  `json:"started_at"` // Unix seconds
	Hosts        int    `json:"hosts"`      // distinct hosts seen (scan results and ARP)
	Attached     bool   `json:"attached"`   // a client is attached
}

// Status returns the sensor's current status.
func (h *Hub) Status() SensorStatus {
	h.mu.Lock()
	defer h.mu.Unlock()
	r := h.ready
	seen := map[string]struct{}{}
	for k := range h.kept {
		if strings.HasPrefix(k, "r:") || strings.HasPrefix(k, "a:") {
			seen[k[strings.Index(k, ":")+1:]] = struct{}{}
		}
	}
	return SensorStatus{
		AppVersion:   r.AppVersion,
		ProtoVersion: r.ProtoVersion,
		Hostname:     r.Hostname,
		OS:           r.OS,
		Arch:         r.Arch,
		Elevated:     r.Elevated,
		StartedAt:    h.started.Unix(),
		Hosts:        len(seen),
		Attached:     h.cur != nil,
	}
}
