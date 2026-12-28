package scan

import (
	"fmt"
	"sort"
	"strings"
)

// This file resolves raw broadcast-discovery ServiceInfo events (mDNS, SSDP,
// WS-Discovery) into display-ready views: name cleanup, TXT-record decoding,
// UPnP URN prettification, and per-IP aggregation of repeated announcements.
//
// It exists so that every interface (the Windows GUI today; a CLI or future
// Linux/BSD GUI tomorrow) sees identical grouping and naming without
// reimplementing it — this logic used to live only in cmd/gui-win/listview.go,
// which meant every other interface either showed nothing or dumped raw,
// unformatted protocol data (bare UPnP URNs, undecoded mDNS TXT records).

// ---------------------------------------------------------------------------
// mDNS
// ---------------------------------------------------------------------------

// MDNSView is the fully-resolved, display-ready view of a single mDNS
// service record. Unlike SSDP/WSD, mDNS is rendered one row per
// (ip, type, instance name) rather than grouped per IP, so a view is a pure
// function of the latest record for that identity — no server-side history
// is needed beyond what BuildMDNSView is given.
type MDNSView struct {
	IP           string
	Key          string // dedup identity: ip + type + instance name
	Name         string // cleaned instance/friendly name
	ServiceType  string // friendly service type ("_ipp._tcp" -> "IPP Printer")
	DeviceModel  string
	Capabilities string
	Notes        string
	Raw          []string // original TXT records, for "copy raw data"
}

// MDNSKey returns the dedup identity BuildMDNSView will use for (ip, svc).
func MDNSKey(ip string, svc ServiceInfo) string {
	return ip + "\x00" + svc.Type + "\x00" + svc.Name
}

// BuildMDNSView resolves a raw mDNS ServiceInfo into a display-ready view.
func BuildMDNSView(ip string, svc ServiceInfo) MDNSView {
	txt := parseTXTMap(svc.Details)

	// Instance name with DNS label escapes and RAOP MAC-prefix removed.
	// For Googlecast, the mDNS instance is an opaque UUID; use fn= (friendly
	// name) instead.
	name := cleanDNSLabel(svc.Name)
	if svc.Type == "_googlecast._tcp" {
		if fn := txtOr(txt, "fn", ""); fn != "" {
			name = fn
		}
	}

	// Best device/model label. Note: RAOP (_raop._tcp) uses md= for metadata
	// types ("0,1,2"), not model; the correct model key for RAOP/AirPlay
	// devices is am= (Apple model).
	deviceName := txtOr(txt, "fn", txtOr(txt, "ty", txtOr(txt, "am", txtOr(txt, "md", txtOr(txt, "model", "")))))
	device := "—"
	if deviceName != "" {
		mfr := txtOr(txt, "manufacturer", txtOr(txt, "integrator", ""))
		// Only prepend manufacturer when the device name doesn't already start with it.
		if mfr != "" && !strings.HasPrefix(strings.ToLower(deviceName), strings.ToLower(mfr)) {
			device = mfr + " " + deviceName
		} else {
			device = deviceName
		}
	}

	return MDNSView{
		IP:           ip,
		Key:          MDNSKey(ip, svc),
		Name:         name,
		ServiceType:  mdnsPrettyType(svc.Type),
		DeviceModel:  device,
		Capabilities: mdnsCapabilities(txt),
		Notes:        mdnsNotes(txt),
		Raw:          svc.Details,
	}
}

var mdnsPrettyTypes = map[string]string{
	"_http._tcp":        "Web UI",
	"_https._tcp":       "Web UI (HTTPS)",
	"_ssh._tcp":         "SSH",
	"_workstation._tcp": "Workstation",
	"_device-info._tcp": "Device Info",
	"_googlecast._tcp":  "Chromecast",
	"_airplay._tcp":     "AirPlay",
	"_raop._tcp":        "AirPlay Audio",
	"_printer._tcp":     "Printer",
	"_ipp._tcp":         "IPP Printer",
	"_ipps._tcp":        "IPP Printer (TLS)",
	"_smb._tcp":         "SMB Share",
	"_afp._tcp":         "AFP Share",
	"_nfs._tcp":         "NFS Share",
	"_hap._tcp":         "HomeKit",
}

// mdnsPrettyType returns a human-readable label for a mDNS service type
// string. This is a display label for a dedicated "Service" column, distinct
// from the more general-purpose ServiceFriendlyName (used for the merged
// Services tab), so it deliberately keeps its own mapping.
func mdnsPrettyType(serviceType string) string {
	if v, ok := mdnsPrettyTypes[serviceType]; ok {
		return v
	}
	// Generic cleanup: strip leading _ and trailing ._tcp / ._udp.
	s := strings.TrimPrefix(serviceType, "_")
	s = strings.TrimSuffix(s, "._tcp")
	s = strings.TrimSuffix(s, "._udp")
	return s
}

// mdnsCapabilities decodes boolean TXT flags into a human-readable string.
// Returns "—" when no known capabilities are set.
func mdnsCapabilities(txt map[string]string) string {
	var caps []string
	boolOn := func(key, label string) {
		v := strings.ToLower(txt[key])
		if v == "t" || v == "true" || v == "1" || v == "yes" {
			caps = append(caps, label)
		}
	}
	boolOn("color", "Color")
	boolOn("scan", "Scan")
	boolOn("duplex", "Duplex")
	boolOn("fax", "Fax")
	boolOn("print_wfds", "WSD Print")
	if m := txt["mopria-certified"]; m != "" {
		caps = append(caps, "Mopria "+m)
	}
	if len(caps) == 0 {
		return "—"
	}
	return strings.Join(caps, " · ")
}

// mdnsNotes returns the remaining useful TXT key:value pairs that aren't
// already decoded into other columns, skipping opaque/binary values.
func mdnsNotes(txt map[string]string) string {
	return extraTXT(txt,
		// decoded into Device/Model column
		"fn", "ty", "am", "md", "model", "manufacturer", "integrator", "serialnumber", "fv",
		// decoded into Capabilities column
		"color", "scan", "duplex", "fax", "print_wfds", "mopria-certified",
		// version / protocol boilerplate
		"ve", "srcvers", "txtvers", "protovers",
		// AirPlay/_airplay._tcp protocol internals — opaque hex, bitmasks, or internal state
		"features", "flags", "rsf", "gcgl", "acl", "fex", "at", "gid", "deviceid",
		"btaddr", // Bluetooth MAC — internal Apple pairing detail
		"osvers", // OS version (e.g. tvOS build); no clean label available
		// RAOP/_raop._tcp codec/protocol boilerplate (not useful to display)
		"cn",  // codec numbers (e.g. 0,1,2,3)
		"da",  // digest auth enabled flag
		"et",  // encryption types
		"ft",  // feature flags (hex bitmask pair)
		"ov",  // OS version (same as osvers, used in RAOP)
		"sf",  // status flags bitmask (HAP and RAOP)
		"tp",  // transport (always UDP)
		"vn",  // version integer (65537 = 1.1)
		"vs",  // AirTunes server version string
		"vv",  // AirPlay internal version flag
		"igl", // in-group-lead flag
		// HAP/_hap._tcp pairing internals
		"c#", // configuration number (internal counter)
		"ci", // category identifier (HAP device class)
		"s#", // state number (internal counter)
		"ff", // feature flags bitmask
		"pv", // pairing protocol version (boilerplate)
		"sh", // setup hash (opaque base64 blob)
		// opaque identifiers / binary blobs
		"pdl", "urf", "uuid", "pk", "psi", "ic", "ca", "bs",
		"id", "cd", "rm", "nf", "pi", "st",
	)
}

// parseTXTMap splits mDNS TXT record strings ("key=value") into a lower-cased
// key map.
func parseTXTMap(records []string) map[string]string {
	m := make(map[string]string, len(records))
	for _, r := range records {
		eq := strings.IndexByte(r, '=')
		if eq < 0 {
			continue
		}
		m[strings.ToLower(r[:eq])] = r[eq+1:]
	}
	return m
}

// txtOr returns the value for key from m, or fallback if missing/empty.
func txtOr(m map[string]string, key, fallback string) string {
	if v, ok := m[key]; ok && v != "" {
		return v
	}
	return fallback
}

// extraTXT returns key: value pairs for all keys not in the skip list,
// suppressing opaque hex/binary values.
func extraTXT(m map[string]string, skip ...string) string {
	skipSet := make(map[string]bool, len(skip))
	for _, s := range skip {
		skipSet[s] = true
	}
	var parts []string
	for k, v := range m {
		if skipSet[k] || v == "" || isOpaqueBlob(v) {
			continue
		}
		parts = append(parts, k+": "+v)
	}
	if len(parts) == 0 {
		return "—"
	}
	sort.Strings(parts)
	return strings.Join(parts, " · ")
}

// isOpaqueBlob returns true if v appears to be an opaque binary value with no
// human-readable meaning — either a long pure-hex string or a base64 blob.
func isOpaqueBlob(v string) bool {
	if len(v) <= 8 {
		return false
	}
	allHex := true
	allB64 := true
	padding := 0
	for i, c := range v {
		isHexChar := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHexChar {
			allHex = false
		}
		isB64Char := isHexChar || (c >= 'g' && c <= 'z') || (c >= 'G' && c <= 'Z') || c == '+' || c == '/'
		if c == '=' {
			// Padding is only valid at the end of a base64 string.
			if i < len(v)-2 {
				allB64 = false
			}
			padding++
		} else if !isB64Char {
			allB64 = false
		}
	}
	if allHex {
		return true
	}
	// Accept as base64 only when it has padding or is long enough to be a hash/token.
	return allB64 && (padding > 0 || len(v) >= 20)
}

// ---------------------------------------------------------------------------
// SSDP
// ---------------------------------------------------------------------------

// SSDPView is the fully-resolved, display-ready aggregate of every SSDP
// announcement seen from one IP. Server and Location are taken from the
// first announcement that carries them (an SSDP device can send several
// M-SEARCH responses before one happens to include a header); Type tracks
// the highest-scoring ST seen via ssdpDeviceScore; Services lists every
// distinct service URN's short name across all announcements.
type SSDPView struct {
	IP       string
	Server   string
	Type     string
	Services string
	Location string
	Raw      []ServiceInfo

	bestST string // internal: highest-scoring raw ST seen so far, drives Type
}

// Update folds one more raw SSDP announcement into the view.
func (v *SSDPView) Update(ip string, svc ServiceInfo) {
	v.IP = ip
	first := len(v.Raw) == 0
	v.Raw = append(v.Raw, svc)

	if v.Server == "" || v.Location == "" {
		for _, d := range svc.Details {
			if v.Location == "" && strings.HasPrefix(d, "location:") {
				v.Location = strings.TrimPrefix(d, "location:")
			}
			if v.Server == "" && strings.HasPrefix(d, "server:") {
				v.Server = ssdpCleanServer(strings.TrimPrefix(d, "server:"))
			}
		}
	}

	if first || ssdpDeviceScore(svc.Type) > ssdpDeviceScore(v.bestST) {
		v.bestST = svc.Type
		v.Type = ssdpPrettyType(svc.Type)
	}

	v.Services = ssdpServicesColumn(v.Raw)
}

// ssdpServicesColumn dedups and truncates ("+N more") the list of service
// names found across every raw record accumulated for one IP.
func ssdpServicesColumn(raw []ServiceInfo) string {
	seen := map[string]bool{}
	var names []string
	for _, s := range raw {
		if name := ssdpServiceName(s.Type); name != "" && !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}
	switch {
	case len(names) == 0:
		return "—"
	case len(names) <= 3:
		return strings.Join(names, ", ")
	default:
		return strings.Join(names[:3], ", ") + fmt.Sprintf(" (+%d)", len(names)-3)
	}
}

// ssdpCleanServer formats a UPnP Server header for display.
// "Samsung-Linux/4.1, UPnP/1.0, SmartTV2013" → "Samsung-Linux/4.1 · UPnP/1.0"
func ssdpCleanServer(s string) string {
	parts := strings.SplitN(s, ", ", 3)
	if len(parts) >= 2 {
		return parts[0] + " · " + parts[1]
	}
	return s
}

// ssdpPrettyType converts a UPnP ST header value to a human-readable label.
// Service types (urn:…:service:…) return empty string — they are listed in
// the Services column instead.
func ssdpPrettyType(st string) string {
	switch st {
	case "upnp:rootdevice":
		return "UPnP Device"
	case "ssdp:all", "":
		return "—"
	}
	if strings.HasPrefix(st, "uuid:") {
		return "—"
	}
	if strings.Contains(st, ":device:") {
		parts := strings.Split(st, ":")
		for i, p := range parts {
			if p == "device" && i+1 < len(parts) {
				return camelToWords(parts[i+1])
			}
		}
	}
	if strings.Contains(st, ":service:") {
		return "" // service URNs go in the Services column, not Type
	}
	return st
}

// ssdpServiceName extracts the service name from a UPnP service URN.
// Returns "" for non-service ST values.
func ssdpServiceName(st string) string {
	if !strings.Contains(st, ":service:") {
		return ""
	}
	parts := strings.Split(st, ":")
	for i, p := range parts {
		if p == "service" && i+1 < len(parts) {
			return parts[i+1]
		}
	}
	return ""
}

// ssdpDeviceScore returns a priority score for an ST value.
// Higher = more descriptive; used to pick the best entry for the Type column.
func ssdpDeviceScore(st string) int {
	switch {
	case st == "" || strings.HasPrefix(st, "uuid:") || st == "ssdp:all":
		return 0
	case strings.Contains(st, ":service:"):
		return 1
	case st == "upnp:rootdevice":
		return 2
	case strings.Contains(st, ":device:"):
		return 3
	default:
		return 1
	}
}

// camelToWords inserts spaces before uppercase letters in a CamelCase string.
func camelToWords(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 4)
	for i, c := range s {
		if i > 0 && c >= 'A' && c <= 'Z' {
			b.WriteByte(' ')
		}
		b.WriteRune(c)
	}
	return b.String()
}

// RawText formats every raw SSDP record accumulated for this IP as a
// multi-line string suitable for clipboard copy.
func (v SSDPView) RawText() string {
	if len(v.Raw) == 0 {
		return "(no data)"
	}
	var b strings.Builder
	for _, s := range v.Raw {
		b.WriteString("ST: ")
		b.WriteString(s.Type)
		b.WriteByte('\n')
		for _, d := range s.Details {
			b.WriteString(d)
			b.WriteByte('\n')
		}
		b.WriteByte('\n')
	}
	return strings.TrimRight(b.String(), "\n")
}

// ---------------------------------------------------------------------------
// WS-Discovery
// ---------------------------------------------------------------------------

// WSDView is the fully-resolved, display-ready aggregate of every
// WS-Discovery announcement seen from one IP. Types/Scopes/EndpointUUID are
// taken from the first announcement (a device's identity doesn't change
// between Hello messages); TransportURLs is refreshed whenever a later
// announcement carries a non-empty XAddrs list.
type WSDView struct {
	IP            string
	Types         string
	TransportURLs string
	Scopes        string
	EndpointUUID  string
	Raw           []ServiceInfo
}

// Update folds one more raw WSD announcement into the view.
func (v *WSDView) Update(ip string, svc ServiceInfo) {
	v.IP = ip
	first := len(v.Raw) == 0
	v.Raw = append(v.Raw, svc)

	dev := WsdServiceInfoToDevice(svc)
	if first {
		v.Types = orDash(dev.FriendlyTypes())
		v.Scopes = orDash(dev.FriendlyScopes())
		v.EndpointUUID = orDash(strings.TrimPrefix(dev.EndpointAddr, "urn:uuid:"))
	}
	if xaddrs := strings.Join(dev.XAddrs, "  "); xaddrs != "" {
		v.TransportURLs = xaddrs
	} else if v.TransportURLs == "" {
		v.TransportURLs = "—"
	}
}

func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

// RawText formats every raw WSD record accumulated for this IP as a
// multi-line string suitable for clipboard copy.
func (v WSDView) RawText() string {
	if len(v.Raw) == 0 {
		return "(no data)"
	}
	var b strings.Builder
	for _, s := range v.Raw {
		b.WriteString("Type: ")
		b.WriteString(s.Type)
		b.WriteByte('\n')
		for _, d := range s.Details {
			b.WriteString(d)
			b.WriteByte('\n')
		}
		b.WriteByte('\n')
	}
	return strings.TrimRight(b.String(), "\n")
}
