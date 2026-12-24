package scan

import (
	"strings"

	"github.com/demicloud/netscope/internal/netinfo"
)

// Provenance says how a piece of device identity is known. The two must never
// be blurred: a printer that announces itself over IPP is confirmed, a host
// that merely has port 9100 open is inferred.
type Provenance string

const (
	// Confirmed means the device said so itself (SNMP, mDNS/SSDP/WSD
	// announcements, protocol banners).
	Confirmed Provenance = "confirmed"
	// Inferred means it is a deduction (MAC vendor, open ports, hostname,
	// OS guess) and may be wrong.
	Inferred Provenance = "inferred"
)

// IdentField is one attribute of a device identity with its provenance.
type IdentField struct {
	Value      string     `json:"value,omitempty"`
	Provenance Provenance `json:"provenance,omitempty"`
	Evidence   string     `json:"evidence,omitempty"` // where it came from, e.g. "mDNS _ipp._tcp", "MAC vendor"
}

// DeviceIdentity describes what a host is. Fields are empty when unknown.
type DeviceIdentity struct {
	Class        IdentField `json:"class"`        // Printer, Smart TV, Router, Windows PC...
	Manufacturer IdentField `json:"manufacturer"` // maker of the device
	Model        IdentField `json:"model"`
}

// Known reports whether anything was identified.
func (d DeviceIdentity) Known() bool {
	return d.Class.Value != "" || d.Manufacturer.Value != "" || d.Model.Value != ""
}

// Device classes.
const (
	ClassRouter       = "Router"
	ClassNetwork      = "Network device"
	ClassAccessPoint  = "Access point"
	ClassPrinter      = "Printer"
	ClassSmartTV      = "Smart TV"
	ClassMediaPlayer  = "Media player"
	ClassSpeaker      = "Smart speaker"
	ClassNAS          = "NAS"
	ClassCamera       = "Camera"
	ClassGameConsole  = "Game console"
	ClassPhone        = "Phone or tablet"
	ClassIoT          = "IoT device"
	ClassWindowsPC    = "Windows PC"
	ClassMac          = "Mac"
	ClassLinuxHost    = "Linux host"
	ClassSBC          = "Single-board computer"
	ClassVirtualizing = "Virtual machine"
)

// Candidate weights. Anything a device announced about itself outranks every
// deduction.
const (
	wConfirmedStrong = 120 // structured self-description (model, manufacturer)
	wConfirmed       = 110 // a self-announced service type
	wInferPorts      = 60
	wInferVendor     = 50
	wInferHostname   = 45
	wInferOS         = 40
)

type identCand struct {
	val, evidence string
	prov          Provenance
	weight        int
}

type identPick struct{ best identCand }

func (p *identPick) offer(val, evidence string, prov Provenance, weight int) {
	if val == "" {
		return
	}
	if p.best.val == "" || weight > p.best.weight {
		p.best = identCand{val, evidence, prov, weight}
	}
}

func (p identPick) field() IdentField {
	return IdentField{Value: p.best.val, Provenance: p.best.prov, Evidence: p.best.evidence}
}

// identify combines everything known about a host into a DeviceIdentity.
func identify(r Result) DeviceIdentity {
	var class, mfr, model identPick
	if r.IsGateway {
		class.offer(ClassRouter, "default gateway", Inferred, 65)
	}

	// ---- Self-announced services ----
	for _, s := range r.Services {
		identFromService(s, &class, &mfr, &model)
	}

	// ---- SNMP sysDescr ----
	if r.SNMP != nil && r.SNMP.SysDescr != "" {
		d := r.SNMP.SysDescr
		if c := classFromText(d); c != "" {
			class.offer(c, "SNMP sysDescr", Confirmed, wConfirmed)
		}
		if m := brandIn(d); m != "" {
			mfr.offer(m, "SNMP sysDescr", Confirmed, wConfirmed)
		}
		if c := classFromText(d); c != "" {
			model.offer(clip(firstLine(d), 60), "SNMP sysDescr", Confirmed, wConfirmed)
		}
	}

	// ---- Banners: a product name the service printed about itself ----
	for _, b := range []struct{ src, text string }{
		{"HTTP banner", r.Banner.HTTP}, {"HTTPS banner", r.Banner.HTTPS},
		{"TLS certificate", r.Banner.TLSCert}, {"Telnet banner", r.Banner.Telnet},
		{"FTP banner", r.Banner.FTP},
	} {
		if b.text == "" {
			continue
		}
		if c := classFromText(b.text); c != "" {
			class.offer(c, b.src, Confirmed, wConfirmed-5)
		}
		if m := brandIn(b.text); m != "" {
			mfr.offer(m, b.src, Confirmed, wConfirmed-5)
		}
	}

	// ---- Inference: open ports ----
	for _, p := range r.OpenPorts {
		switch p {
		case 9100, 515, 631:
			class.offer(ClassPrinter, "open print port", Inferred, wInferPorts)
		case 554, 8554:
			class.offer(ClassCamera, "open RTSP port", Inferred, wInferPorts-10)
		case 8008, 8009:
			class.offer(ClassMediaPlayer, "open Cast port", Inferred, wInferPorts)
		case 62078:
			class.offer(ClassPhone, "iOS sync port open", Inferred, wInferPorts)
		}
	}

	// ---- Inference: MAC vendor ----
	if r.Vendor != "" {
		mfr.offer(r.Vendor, "MAC vendor", Inferred, wInferVendor)
		if c := classFromVendor(r.Vendor); c != "" {
			class.offer(c, "MAC vendor "+r.Vendor, Inferred, wInferVendor)
		}
	}

	// ---- Inference: hostname ----
	for _, h := range []string{r.Hostname, r.NetBIOS} {
		if c := classFromHostname(h); c != "" {
			class.offer(c, "hostname "+h, Inferred, wInferHostname)
		}
	}

	// ---- Inference: OS guess ----
	if r.OS != OSUnknown {
		ev := "OS guess " + string(r.OS)
		switch r.OS {
		case OSWindows:
			class.offer(ClassWindowsPC, ev, Inferred, wInferOS)
		case OSMacOS:
			class.offer(ClassMac, ev, Inferred, wInferOS)
		case OSLinux:
			class.offer(ClassLinuxHost, ev, Inferred, wInferOS-5)
		case OSRouterOS, OSCiscoIOS, OSJunOS, OSUbiquiti, OSAruba, OSFortinet, OSNetwork:
			class.offer(ClassNetwork, ev, Inferred, wInferOS+10)
		}
	}

	return DeviceIdentity{Class: class.field(), Manufacturer: mfr.field(), Model: model.field()}
}

func identFromService(s ServiceInfo, class, mfr, model *identPick) {
	t := strings.ToLower(s.Type)
	ev := strings.ToUpper(s.Source) + " " + s.Type
	switch s.Source {
	case "mdns":
		switch {
		case has(t, "_ipp", "_printer", "_pdl-datastream", "_scanner"):
			class.offer(ClassPrinter, ev, Confirmed, wConfirmed)
		case has(t, "_googlecast"):
			md := kv(s.Details, "md")
			c := ClassMediaPlayer
			if has(strings.ToLower(md), "tv", "bravia") {
				c = ClassSmartTV
			} else if has(strings.ToLower(md), "home", "nest audio", "mini", "max") {
				c = ClassSpeaker
			}
			class.offer(c, ev, Confirmed, wConfirmed)
			model.offer(md, ev+" md", Confirmed, wConfirmedStrong)
		case has(t, "_airplay", "_raop"):
			if m := kv(s.Details, "model"); m != "" {
				model.offer(m, ev+" model", Confirmed, wConfirmedStrong)
				mfr.offer("Apple", ev+" model", Confirmed, wConfirmedStrong)
				switch {
				case strings.HasPrefix(m, "AppleTV"):
					class.offer(ClassMediaPlayer, ev+" model", Confirmed, wConfirmedStrong)
				case strings.HasPrefix(m, "AudioAccessory"):
					class.offer(ClassSpeaker, ev+" model", Confirmed, wConfirmedStrong)
				case strings.HasPrefix(m, "Mac"):
					class.offer(ClassMac, ev+" model", Confirmed, wConfirmedStrong)
				}
			}
		case has(t, "_hap"):
			class.offer(ClassIoT, ev+" (HomeKit)", Confirmed, wConfirmed-10)
			model.offer(kv(s.Details, "md"), ev+" md", Confirmed, wConfirmedStrong)
		case has(t, "_ssh"), has(t, "_sftp-ssh"):
		case has(t, "_adisk", "_afpovertcp") && strings.Contains(strings.ToLower(s.Name), "nas"):
			class.offer(ClassNAS, ev, Inferred, wInferPorts)
		}
		// Printer TXT records name the maker and model outright.
		if m := kv(s.Details, "usb_MFG"); m != "" {
			mfr.offer(m, ev+" usb_MFG", Confirmed, wConfirmedStrong)
		}
		if m := firstNonEmpty(kv(s.Details, "usb_MDL"), kv(s.Details, "ty"), kv(s.Details, "product")); m != "" && has(t, "_ipp", "_printer", "_pdl-datastream") {
			model.offer(strings.Trim(m, "()"), ev+" TXT", Confirmed, wConfirmedStrong)
		}
	case "ssdp":
		switch {
		case has(t, "internetgatewaydevice", "wandevice", "wanconnectiondevice"):
			class.offer(ClassRouter, ev, Confirmed, wConfirmed)
		case has(t, "wlanaccesspoint", "wfadevice"):
			class.offer(ClassAccessPoint, ev, Confirmed, wConfirmed-5)
		case has(t, "printer"):
			class.offer(ClassPrinter, ev, Confirmed, wConfirmed)
		case has(t, "mediarenderer", "dial-multiscreen"):
			class.offer(ClassMediaPlayer, ev, Inferred, wInferPorts+5)
		case has(t, "mediaserver"):
			class.offer(ClassNAS, ev, Inferred, wInferPorts-5)
		}
		if srv := kv(s.Details, "server"); srv != "" {
			if m := brandIn(srv); m != "" {
				mfr.offer(m, "SSDP server header", Confirmed, wConfirmed-5)
			}
		}
	case "wsd":
		switch {
		case has(t, "printdevice", "printer"):
			class.offer(ClassPrinter, ev, Confirmed, wConfirmed)
		case has(t, "networkvideotransmitter", "onvif"):
			class.offer(ClassCamera, ev, Confirmed, wConfirmed)
		}
		for _, d := range s.Details {
			if rest, ok := strings.CutPrefix(d, "scope:onvif://www.onvif.org/"); ok {
				if v, ok := strings.CutPrefix(rest, "hardware/"); ok {
					model.offer(v, "ONVIF scope", Confirmed, wConfirmedStrong)
				}
				if v, ok := strings.CutPrefix(rest, "name/"); ok {
					mfr.offer(brandIn(v), "ONVIF scope", Confirmed, wConfirmed)
				}
				class.offer(ClassCamera, "ONVIF scope", Confirmed, wConfirmed)
			}
		}
	}
}

// classFromText maps self-reported product text to a class.
func classFromText(s string) string {
	l := strings.ToLower(s)
	switch {
	case has(l, "laserjet", "officejet", "deskjet", "pixma", "imagerunner", "workcentre", "printer", "bizhub", "ecosys", "mfc-", "dcp-"):
		return ClassPrinter
	case has(l, "routeros", "internetgateway", "gateway", "router", "edgeos", "openwrt", "dd-wrt", "pfsense", "opnsense"):
		return ClassRouter
	case has(l, "access point", "unifi ap", "wireless ap"):
		return ClassAccessPoint
	case has(l, "switch", "catalyst", "junos", "cisco ios", "procurve"):
		return ClassNetwork
	case has(l, "synology", "diskstation", "qnap", "readynas", "truenas"):
		return ClassNAS
	case has(l, "ip camera", "ipcamera", "hikvision", "dahua", "axis communications", "netcam"):
		return ClassCamera
	case has(l, "smart tv", "smarttv", "webos", "tizen", "bravia", "smartcast", "vizio"):
		return ClassSmartTV
	case has(l, "roku", "chromecast", "fire tv", "apple tv", "shield"):
		return ClassMediaPlayer
	}
	return ""
}

var brands = []string{
	"HP", "Hewlett-Packard", "Brother", "Canon", "Epson", "Ricoh", "Xerox", "Kyocera", "Lexmark", "Konica Minolta",
	"Synology", "QNAP", "MikroTik", "Ubiquiti", "Cisco", "Juniper", "Aruba", "Netgear", "TP-Link", "ASUS",
	"Hikvision", "Dahua", "Axis", "Samsung", "LG", "Sony", "Vizio", "Roku", "Sonos", "Philips", "Apple", "Google",
	"Amazon", "Fortinet", "pfSense", "OPNsense",
}

// brandIn returns the first known brand named in s, as a whole word.
func brandIn(s string) string {
	l := strings.ToLower(s)
	for _, b := range brands {
		lb := strings.ToLower(b)
		for i := 0; ; {
			j := strings.Index(l[i:], lb)
			if j < 0 {
				break
			}
			j += i
			end := j + len(lb)
			if (j == 0 || !isAlnum(l[j-1])) && (end == len(l) || !isAlnum(l[end])) {
				return b
			}
			i = end
		}
	}
	return ""
}

func isAlnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9'
}

func classFromVendor(v string) string {
	l := strings.ToLower(v)
	switch {
	case has(l, "roku"):
		return ClassMediaPlayer
	case has(l, "sonos"):
		return ClassSpeaker
	case has(l, "espressif", "tuya", "shelly", "signify", "philips lighting", "ring ", "nest labs", "ecobee", "wyze", "sengled", "tp-link smart"):
		return ClassIoT
	case has(l, "hikvision", "dahua", "reolink", "axis comm", "amcrest", "foscam"):
		return ClassCamera
	case has(l, "synology", "qnap", "western digital"):
		return ClassNAS
	case has(l, "hewlett", "brother", "seiko epson", "lexmark", "ricoh", "xerox", "kyocera", "konica"):
		return ClassPrinter
	case has(l, "nintendo", "sony interactive"):
		return ClassGameConsole
	case has(l, "raspberry"):
		return ClassSBC
	case has(l, "vmware", "qemu", "xensource", "parallels"):
		return ClassVirtualizing
	case has(l, "mikrotik", "ubiquiti", "netgear", "cisco", "juniper", "aruba", "d-link", "zyxel", "tp-link", "fortinet"):
		return ClassNetwork
	}
	return ""
}

func classFromHostname(h string) string {
	l := strings.ToLower(h)
	switch {
	case l == "":
		return ""
	case has(l, "iphone", "ipad", "android", "galaxy", "pixel-"):
		return ClassPhone
	case strings.HasPrefix(l, "brw"), strings.HasPrefix(l, "npi"), has(l, "printer", "laserjet", "officejet", "epson"):
		return ClassPrinter
	case has(l, "roku", "chromecast", "appletv", "apple-tv", "firetv"):
		return ClassMediaPlayer
	case has(l, "-tv", "tv-", "bravia", "webos"):
		return ClassSmartTV
	case has(l, "cam", "ipc-"):
		return ClassCamera
	case has(l, "nas", "diskstation"):
		return ClassNAS
	case has(l, "macbook", "imac", "mac-mini", "macmini"):
		return ClassMac
	}
	return ""
}

func has(s string, subs ...string) bool {
	for _, x := range subs {
		if strings.Contains(s, x) {
			return true
		}
	}
	return false
}

// kv finds "key=value" (mDNS TXT) or "key:value" (SSDP headers) in details.
func kv(details []string, key string) string {
	for _, d := range details {
		for _, sep := range []string{"=", ":"} {
			if k, v, ok := strings.Cut(d, sep); ok && strings.EqualFold(strings.TrimSpace(k), key) {
				return strings.TrimSpace(v)
			}
		}
	}
	return ""
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

func firstLine(s string) string {
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		return s[:i]
	}
	return s
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// defaultGateways returns the set of default-gateway addresses on this
// sensor's interfaces.
func defaultGateways() map[string]bool {
	out := map[string]bool{}
	for _, e := range netinfo.ReadInterfaces() {
		if e.Gateway4 != "" {
			out[e.Gateway4] = true
		}
	}
	return out
}
