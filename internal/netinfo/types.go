package netinfo

// ARPResult carries a single ARP table entry — either from the OS neighbor
// table (arp-snapshot) or from the continuous ARP poll (arp-start).
type ARPResult struct {
	IP      string `json:"ip"`
	MAC     string `json:"mac"`
	Type    string `json:"type,omitempty"`     // "dynamic", "static", "other"
	IfIndex uint32 `json:"if_index,omitempty"` // interface index
	// Interface is the interface name when the source provides it.
	Interface string `json:"interface,omitempty"`
}

// DNSCacheEntry carries a single DNS resolver cache entry.
type DNSCacheEntry struct {
	Name string `json:"name"`
	Type string `json:"type"` // "A", "AAAA", "CNAME", "PTR", "MX", etc.
}

// RouteEntry carries a single IPv4 routing-table entry.
type RouteEntry struct {
	Dest    string `json:"dest"`
	Mask    string `json:"mask"`
	Gateway string `json:"gateway"`
	// GatewayMAC is the neighbour-table MAC of Gateway when known (set by the sensor).
	GatewayMAC string `json:"gateway_mac,omitempty"`
	IfIndex    uint32 `json:"if_index,omitempty"`
	Interface  string `json:"interface,omitempty"` // interface name when the OS backend can resolve it
	Metric     uint32 `json:"metric,omitempty"`
	Protocol   string `json:"protocol,omitempty"`
	Type       string `json:"type,omitempty"`
	Policy     uint32 `json:"policy,omitempty"`
}

// SocketEntry carries a single TCP or UDP socket entry.
type SocketEntry struct {
	Proto     string `json:"proto"` // TCP, TCP6, UDP, UDP6
	LocalAddr string `json:"local_addr"`
	LocalPort uint16 `json:"local_port"`
	// Scope says where a listener is reachable: "all interfaces", "loopback"
	// or the interface owning the bound address (set by the sensor).
	Scope      string `json:"scope,omitempty"`
	RemoteAddr string `json:"remote_addr,omitempty"`
	RemotePort uint16 `json:"remote_port,omitempty"`
	State      string `json:"state,omitempty"` // TCP only
	PID        uint32 `json:"pid,omitempty"`
	Process    string `json:"process,omitempty"`
}

// HostsEntry carries a single hosts-file entry.
type HostsEntry struct {
	IP        string   `json:"ip"`
	Hostnames []string `json:"hostnames"`
	Comment   string   `json:"comment,omitempty"`
}

// EventLogEntry carries a single Windows Event Log entry for network-related events.
type EventLogEntry struct {
	Time    string `json:"time"`   // RFC 3339 timestamp
	Source  string `json:"source"` // provider / source name
	EventID uint32 `json:"event_id"`
	Log     string `json:"log"`     // "System", "Security", etc.
	Level   string `json:"level"`   // "Information", "Warning", "Error", "Critical"
	Summary string `json:"summary"` // short human-readable description
}
