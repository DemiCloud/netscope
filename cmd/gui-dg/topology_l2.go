package guidg

import (
	"net"
	"slices"
	"strings"
	"time"

	"github.com/DemiCloud/DemiGlass/ui"
	"github.com/demicloud/netscope/internal/netinfo"
	"github.com/demicloud/netscope/internal/scan"
)

// An LLDP or CDP advertisement is link-local (bridges do not forward it), so
// its sender is taken to be on the other end of one of the sensor's cables.
// That link is drawn solid. What else hangs off that device is not known, so
// links that assume it are dashed.

// sensorNode stands for the sensor's machine when no host is one of its
// addresses.
const sensorNode = "sensor"

var (
	linkColor    = ui.RGBA{R: 0x3c, G: 0xb3, B: 0x71, A: 255}
	networkColor = classColors[scan.ClassNetwork]
)

// l2Seen is an advertisement and when it reached the GUI. Expiry uses that,
// not the event's own time, so a remote sensor's clock does not matter.
type l2Seen struct {
	ev   netinfo.L2DiscEvent
	seen time.Time
}

// liveNeighbors drops advertisements whose TTL has run out.
func liveNeighbors(all []l2Seen, now time.Time) []netinfo.L2DiscEvent {
	var out []netinfo.L2DiscEvent
	for _, n := range all {
		if n.ev.TTL <= 0 || now.Sub(n.seen) <= time.Duration(n.ev.TTL)*time.Second {
			out = append(out, n.ev)
		}
	}
	return out
}

// l2Link is one device directly connected to the sensor.
type l2Link struct {
	id            string // the matching host's node ID, else "l2:<name>"
	name          string
	ports         []string
	bridges, ap   bool
	phone, router bool
}

// directLinks merges the advertisements into one link per device.
func directLinks(hosts []scan.Result, events []netinfo.L2DiscEvent, ifs []netinfo.InterfaceEntry) []l2Link {
	var links []l2Link
	for _, ev := range events {
		if ownMAC(ifs, ev.SrcMAC) { // the sensor's machine advertising itself
			continue
		}
		id := matchHost(hosts, ev)
		if id == "" {
			id = "l2:" + strings.ToLower(ev.Device)
		}
		i := slices.IndexFunc(links, func(l l2Link) bool { return l.id == id || strings.EqualFold(l.name, ev.Device) })
		if i < 0 {
			i = len(links)
			links = append(links, l2Link{id: id, name: ev.Device})
		}
		l := &links[i]
		if ev.PortID != "" && !slices.Contains(l.ports, ev.PortID) {
			l.ports = append(l.ports, ev.PortID)
		}
		for _, c := range ev.Capabilities {
			switch c {
			case "Bridge", "Transparent Bridge", "Source Route Bridge", "Switch":
				l.bridges = true
			case "WLAN AP":
				l.bridges, l.ap = true, true
			case "Telephone", "VoIP Phone":
				l.phone = true
			case "Router":
				l.router = true
			}
		}
	}
	return links
}

// matchHost finds the node of the advertising device by management address,
// then by the frame's source MAC.
func matchHost(hosts []scan.Result, ev netinfo.L2DiscEvent) string {
	for _, a := range ev.Addresses {
		for _, r := range hosts {
			if r.IP.String() == a {
				return a
			}
		}
	}
	for _, r := range hosts {
		if r.MAC != nil && strings.EqualFold(r.MAC.String(), ev.SrcMAC) {
			return r.IP.String()
		}
	}
	return ""
}

func ownMAC(ifs []netinfo.InterfaceEntry, mac string) bool {
	return mac != "" && slices.ContainsFunc(ifs, func(e netinfo.InterfaceEntry) bool { return strings.EqualFold(e.MAC, mac) })
}

// sensorLAN returns the sensor's own addresses, and its IPv4 subnet when it
// has exactly one. With several, which one a neighbor is on is not known.
func sensorLAN(ifs []netinfo.InterfaceEntry) (own map[string]bool, lan *net.IPNet) {
	own = map[string]bool{}
	var subnets []*net.IPNet
	for _, e := range ifs {
		if e.State != "up" || e.Type == "loopback" || e.Type == "tunnel" || e.Type == "virtual" {
			continue
		}
		for _, a := range e.Addrs4 {
			ip, n, err := net.ParseCIDR(a)
			if err != nil || ip.IsLinkLocalUnicast() || ip.IsLoopback() {
				continue
			}
			own[ip.String()] = true
			subnets = append(subnets, n)
		}
	}
	if len(subnets) == 1 {
		lan = subnets[0]
	}
	return own, lan
}

// shortName is the first label of a domain name, to leave room for the port.
func shortName(s string) string {
	if net.ParseIP(s) != nil {
		return s
	}
	short, _, _ := strings.Cut(s, ".")
	return short
}

// addLinks redraws the star around the directly connected devices. It returns
// the node to centre the map on: the device the hosts hang from, else root.
func addLinks(nodes []ui.GraphNode, edges []ui.GraphEdge, root string, hosts []scan.Result, events []netinfo.L2DiscEvent, ifs []netinfo.InterfaceEntry) ([]ui.GraphNode, []ui.GraphEdge, string) {
	links := directLinks(hosts, events, ifs)
	if len(links) == 0 {
		return nodes, edges, root
	}
	own, lan := sensorLAN(ifs)
	node := func(id string) int {
		return slices.IndexFunc(nodes, func(n ui.GraphNode) bool { return n.ID == id })
	}

	self := sensorNode
	for _, r := range hosts {
		if own[r.IP.String()] {
			self = r.IP.String()
			break
		}
	}
	if node(self) < 0 {
		nodes = append(nodes, ui.GraphNode{ID: self, Label: "Sensor", Glyph: "S", Color: unknownColor})
	}

	for _, l := range links {
		if l.id == self {
			continue
		}
		i := node(l.id)
		if i < 0 {
			i = len(nodes)
			nodes = append(nodes, ui.GraphNode{ID: l.id, Label: l.name, Glyph: "?", Color: unknownColor, Dashed: true})
		}
		n := &nodes[i]
		// The advertised type beats a missing or guessed class.
		if n.Glyph == "?" || n.Dashed {
			switch {
			case l.phone:
				n.Glyph, n.Color, n.Dashed = "P", classColors[scan.ClassPhone], false
			case l.ap:
				n.Glyph, n.Color, n.Dashed = "A", networkColor, false
			case l.router:
				n.Glyph, n.Color, n.Dashed = "R", networkColor, false
			case l.bridges:
				n.Glyph, n.Color, n.Dashed = "S", networkColor, false
			}
		}
		if len(l.ports) > 0 {
			n.Label = shortName(n.Label) + " [" + strings.Join(l.ports, ", ") + "]"
		}
	}

	// Hosts hang off a switch only when there is no doubt which one: a single
	// bridging neighbor that is neither a phone nor the gateway itself.
	var hubs []string
	for _, l := range links {
		if l.bridges && !l.phone && l.id != self {
			hubs = append(hubs, l.id)
		}
	}
	center := root
	if len(hubs) == 1 && hubs[0] != root && lan != nil {
		hub := hubs[0]
		center = hub
		for i := range edges {
			if ip := net.ParseIP(edges[i].To); ip != nil && lan.Contains(ip) && edges[i].To != hub && edges[i].To != self {
				edges[i] = ui.GraphEdge{From: hub, To: edges[i].To, Dashed: true}
			}
		}
		// The hub and the sensor reach the gateway through each other.
		edges = slices.DeleteFunc(edges, func(e ui.GraphEdge) bool { return e.To == hub || e.To == self })
		if self != root {
			edges = append(edges, ui.GraphEdge{From: root, To: hub, Dashed: true})
		}
	}

	for _, l := range links {
		if l.id == self {
			continue
		}
		edges = slices.DeleteFunc(edges, func(e ui.GraphEdge) bool {
			return e.From == self && e.To == l.id || e.From == l.id && e.To == self
		})
		edges = append(edges, ui.GraphEdge{From: self, To: l.id, Color: linkColor})
	}
	return nodes, edges, center
}
