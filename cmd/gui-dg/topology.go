package guidg

import (
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/DemiCloud/DemiGlass/ui"
	"github.com/demicloud/netscope/internal/netinfo"
	"github.com/demicloud/netscope/internal/scan"
)

// lanNode is the hub of the map when no default gateway was found.
const lanNode = "lan"

// classColors colours a host by its device class.
var classColors = map[string]ui.RGBA{
	scan.ClassRouter:       {R: 0xe0, G: 0x8a, B: 0x1e, A: 255},
	scan.ClassNetwork:      {R: 0xe0, G: 0x8a, B: 0x1e, A: 255},
	scan.ClassAccessPoint:  {R: 0xe0, G: 0x8a, B: 0x1e, A: 255},
	scan.ClassPrinter:      {R: 0x8e, G: 0x6b, B: 0xc9, A: 255},
	scan.ClassSmartTV:      {R: 0xc9, G: 0x4f, B: 0x7c, A: 255},
	scan.ClassMediaPlayer:  {R: 0xc9, G: 0x4f, B: 0x7c, A: 255},
	scan.ClassSpeaker:      {R: 0xc9, G: 0x4f, B: 0x7c, A: 255},
	scan.ClassGameConsole:  {R: 0xc9, G: 0x4f, B: 0x7c, A: 255},
	scan.ClassNAS:          {R: 0x2a, G: 0x9d, B: 0x8f, A: 255},
	scan.ClassCamera:       {R: 0xc4, G: 0x4e, B: 0x4e, A: 255},
	scan.ClassIoT:          {R: 0x9a, G: 0xa5, B: 0x2e, A: 255},
	scan.ClassPhone:        {R: 0x3d, G: 0x8b, B: 0xd9, A: 255},
	scan.ClassWindowsPC:    {R: 0x3d, G: 0x6f, B: 0xd9, A: 255},
	scan.ClassMac:          {R: 0x3d, G: 0x6f, B: 0xd9, A: 255},
	scan.ClassLinuxHost:    {R: 0x3d, G: 0x6f, B: 0xd9, A: 255},
	scan.ClassSBC:          {R: 0x3d, G: 0x6f, B: 0xd9, A: 255},
	scan.ClassVirtualizing: {R: 0x3d, G: 0x6f, B: 0xd9, A: 255},
}

var (
	unknownColor = ui.RGBA{R: 0x80, G: 0x86, B: 0x90, A: 255}
	badgeUp      = ui.RGBA{R: 0x3c, G: 0xb3, B: 0x71, A: 255}
	badgeDown    = ui.RGBA{R: 0x8a, G: 0x8a, B: 0x8a, A: 255}
)

// liveHosts keeps the results that show a sign of life; an address that only
// failed to answer is not a node.
func liveHosts(hosts []scan.Result) []scan.Result {
	out := make([]scan.Result, 0, len(hosts))
	for _, r := range hosts {
		if r.Alive {
			out = append(out, r)
		}
	}
	return out
}

// topologyGraph turns scan results into a star map: the default gateway in
// the centre (or a "LAN" hub when none was found) and every other host linked
// to it. A host whose class is only inferred has a dashed outline. Devices
// heard over LLDP or CDP are then placed next to the sensor (addLinks).
func topologyGraph(hosts []scan.Result, neighbors []netinfo.L2DiscEvent, ifs []netinfo.InterfaceEntry) (nodes []ui.GraphNode, edges []ui.GraphEdge, root string) {
	hosts = liveHosts(hosts)
	for _, r := range hosts {
		if r.IsGateway {
			root = r.IP.String()
			break
		}
	}
	if root == "" {
		if gw, ok := gatewayNeighbor(neighbors, ifs); ok {
			hosts = append(slices.DeleteFunc(hosts, func(r scan.Result) bool { return r.IP.Equal(gw.IP) }), gw)
			root = gw.IP.String()
		}
	}
	if root == "" {
		root = lanNode
		nodes = append(nodes, ui.GraphNode{ID: lanNode, Label: "LAN", Glyph: "LAN", Size: 34, Color: unknownColor})
	}
	for _, r := range hosts {
		id := r.IP.String()
		n := ui.GraphNode{ID: id, Label: hostLabel(r), Color: unknownColor, Badge: badgeDown, Data: id}
		if r.Alive {
			n.Badge = badgeUp
		}
		if c := r.Device.Class; c.Value != "" {
			if col, ok := classColors[c.Value]; ok {
				n.Color = col
			}
			n.Glyph = strings.ToUpper(c.Value[:1])
			n.Dashed = c.Provenance == scan.Inferred
		} else {
			n.Glyph, n.Dashed = "?", true
		}
		if id == root {
			n.Size = 34
		}
		nodes = append(nodes, n)
		if id != root {
			edges = append(edges, ui.GraphEdge{From: root, To: id})
		}
	}
	return addLinks(nodes, edges, root, hosts, neighbors, ifs)
}

// hostLabel is the name under a node: the hostname, else the IP.
func hostLabel(r scan.Result) string {
	for _, s := range []string{r.Hostname, r.NetBIOS} {
		if s != "" {
			return s
		}
	}
	return r.IP.String()
}

// hostSig changes whenever something the map shows changes.
func hostSig(hosts []scan.Result) string {
	var b strings.Builder
	for _, r := range liveHosts(hosts) {
		fmt.Fprintf(&b, "%s|%t|%t|%s|%v|%s;", r.IP, r.Alive, r.IsGateway, r.Device.Class.Value, r.Device.Class.Provenance, hostLabel(r))
	}
	return b.String()
}

// linkSig is hostSig for what the neighbors add to the map.
func linkSig(neighbors []netinfo.L2DiscEvent, ifs []netinfo.InterfaceEntry) string {
	var b strings.Builder
	for _, n := range neighbors {
		fmt.Fprintf(&b, "%s|%s|%s|%v|%v;", n.Device, n.SrcMAC, n.PortID, n.Capabilities, n.Addresses)
	}
	if len(neighbors) > 0 {
		for _, e := range ifs {
			fmt.Fprintf(&b, "%s|%v|%s;", e.State, e.Addrs4, e.Gateway4)
		}
	}
	return b.String()
}

// topologyView is the Topology tab: a map of every host the sensor knows.
type topologyView struct {
	w   *window
	g   ui.Graph
	sig string
}

func newTopologyView(w *window) *topologyView {
	v := &topologyView{w: w}
	v.g.Layout = ui.GraphRadial
	v.g.OnActivate = func(id string) {
		if net.ParseIP(id) != nil {
			w.hostDetailsIP(id)
		}
	}
	v.g.OnHover = func(id string) string {
		for _, r := range w.reg.allHosts() {
			if r.IP.String() != id {
				continue
			}
			s := id
			if o := w.reg.deviceIPs(id); len(o) > 1 {
				s += " (+" + strings.Join(o[1:], ", ") + ")"
			}
			if l := deviceLabel(r.Device); l != "" {
				s += " - " + l
			} else if r.OS != "" {
				s += " - " + string(r.OS)
			}
			return s
		}
		return ""
	}
	return v
}

func (v *topologyView) Draw(c *ui.Canvas, r ui.Rect) {
	hosts := v.w.reg.allHosts()
	neighbors := liveNeighbors(v.w.reg.l2, time.Now())
	s := hostSig(hosts) + linkSig(neighbors, v.w.ifs)
	if s != v.sig {
		v.sig = s
		nodes, edges, root := topologyGraph(hosts, neighbors, v.w.ifs)
		v.g.Root = root
		v.g.SetGraph(nodes, edges)
	}
	v.g.Draw(c, r)
}

func (v *topologyView) Event(e ui.Event) bool { return v.g.Event(e) }
