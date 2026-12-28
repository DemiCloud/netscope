package guidg

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/DemiCloud/DemiGlass/ui"
	"github.com/demicloud/netscope/internal/netinfo"
)

const (
	// dhcpExchangeGap is the silence that ends an exchange. A client's first
	// retransmissions are 4 and 8 seconds apart (RFC 2131 4.1).
	dhcpExchangeGap = 10 * time.Second
	// dhcpExchangeMax starts a new row for a client that never goes quiet.
	dhcpExchangeMax = 64
	// dhcpCopyWindow is how soon a relay forwards a message.
	dhcpCopyWindow = 2 * time.Second
)

// dhcpExchange is one DHCP tab row: the messages of one client, close in
// time. The transaction ID alone would split a client that starts over.
type dhcpExchange struct {
	id     string
	events []netinfo.DHCPEvent
}

// dhcpLog groups DHCP messages into exchanges.
type dhcpLog struct {
	latest map[string]*dhcpExchange // by client MAC
	byID   map[string]*dhcpExchange
}

// add files e and returns its exchange. copied reports that the same message
// was already filed from another leg of a relay.
func (l *dhcpLog) add(e netinfo.DHCPEvent) (x *dhcpExchange, copied bool) {
	if l.byID == nil {
		l.latest, l.byID = map[string]*dhcpExchange{}, map[string]*dhcpExchange{}
	}
	x = l.latest[e.ClientMAC]
	if x == nil || len(x.events) >= dhcpExchangeMax || e.Time.Sub(x.events[len(x.events)-1].Time) > dhcpExchangeGap {
		x = &dhcpExchange{id: "dhcp" + strconv.Itoa(len(l.byID))}
		l.latest[e.ClientMAC], l.byID[x.id] = x, x
	}
	copied = slices.ContainsFunc(x.events, func(o netinfo.DHCPEvent) bool {
		return o.Type == e.Type && o.XID == e.XID && e.Time.Sub(o.Time) < dhcpCopyWindow
	})
	x.events = append(x.events, e)
	return x, copied
}

// result says how far the exchange was seen to get. A sensor that is not the
// server often misses the reply, so only an ACK counts as a lease.
func (x *dhcpExchange) result() string {
	var outcome, asked string
	var request, inform bool
	for _, e := range x.events {
		switch e.Type {
		case netinfo.DHCPDiscover:
			outcome = ""
			if asked == "" {
				asked = "Looking for a server"
			}
		case netinfo.DHCPOffer:
			if !request {
				asked = "Offered an address"
			}
		case netinfo.DHCPRequest:
			outcome, request = "", true
			if asked = "Requested address"; e.RequestedIP == "" && e.ClientIP != "" {
				asked = "Requested renewal"
			}
		case netinfo.DHCPAck:
			outcome = "Leased"
		case netinfo.DHCPNak:
			outcome = "Refused"
		case netinfo.DHCPRelease:
			outcome = "Released"
		case netinfo.DHCPDecline:
			outcome = "Declined (address in use)"
		case netinfo.DHCPInform:
			inform, asked = true, "Asked for settings"
		}
	}
	switch {
	case outcome == "Leased" && inform && !request:
		return asked
	case outcome != "":
		return outcome
	case asked == "":
		return x.events[len(x.events)-1].Type.String()
	}
	return asked
}

// addresses is every address the client asked for or was given, in order.
func (x *dhcpExchange) addresses() string {
	var out []string
	for _, e := range x.events {
		ip := e.OfferedIP
		if ip == "" {
			ip = e.RequestedIP
		}
		if ip == "" {
			ip = e.ClientIP
		}
		if ip != "" && ip != "0.0.0.0" && !slices.Contains(out, ip) {
			out = append(out, ip)
		}
	}
	return strings.Join(out, dhcpArrow)
}

// last is the newest non-empty value of field.
func (x *dhcpExchange) last(field func(netinfo.DHCPEvent) string) string {
	for i := len(x.events) - 1; i >= 0; i-- {
		if v := field(x.events[i]); v != "" {
			return v
		}
	}
	return ""
}

// cells is the DHCP tab row: Time, Client MAC, Hostname, Result, Address,
// Relay, Server.
func (x *dhcpExchange) cells() []string {
	e := x.events[0]
	return []string{e.Time.Format("15:04:05"), e.ClientMAC,
		x.last(func(e netinfo.DHCPEvent) string { return e.Hostname }),
		x.result(), x.addresses(),
		x.last(func(e netinfo.DHCPEvent) string { return e.Relay }),
		x.last(func(e netinfo.DHCPEvent) string { return e.ServerIP })}
}

var dhcpMessageColumns = []ui.Column{{Title: "Time", Width: 100}, {Title: "Type", Width: 90},
	{Title: "From", Width: 120}, {Title: "To", Width: 120}, {Title: "Relay", Width: 110},
	{Title: "Client IP", Width: 110}, {Title: "Requested IP", Width: 110}, {Title: "Offered IP", Width: 110},
	{Title: "Server IP", Width: 110}, {Title: "Transaction", Width: 90}, {Title: "Vendor Class", Width: 140}}

// dhcpMessageCells is one captured message in the details of an exchange.
func dhcpMessageCells(e netinfo.DHCPEvent) []string {
	return []string{e.Time.Format("15:04:05.000"), e.Type.String(), e.SrcIP, e.DstIP, e.Relay,
		e.ClientIP, e.RequestedIP, e.OfferedIP, e.ServerIP, fmt.Sprintf("%08x", e.XID), e.VendorClass}
}

// title names the client of the exchange.
func (x *dhcpExchange) title() string {
	title := "DHCP " + x.events[0].ClientMAC
	if h := x.cells()[dhcpColName]; h != "" {
		title += " (" + h + ")"
	}
	return title
}

// text is every message of the exchange as a table that says whose it is.
func (x *dhcpExchange) text() string {
	titles := make([]string, len(dhcpMessageColumns))
	for i, c := range dhcpMessageColumns {
		titles[i] = c.Title
	}
	rows := make([][]string, len(x.events))
	for i, e := range x.events {
		rows[i] = dhcpMessageCells(e)
	}
	return x.title() + "\n" + tableText(titles, rows)
}

// DHCP tab columns holding something that can be a host.
const (
	dhcpColMAC     = 1
	dhcpColName    = 2
	dhcpColAddress = 4
	dhcpColRelay   = 5
	dhcpColServer  = 6
)

const dhcpArrow = " \u2192 "

// dhcpClientCol reports whether col describes the client itself.
func dhcpClientCol(col int) bool {
	return col == dhcpColMAC || col == dhcpColName || col == dhcpColAddress
}

// dhcpChips are the chips of one DHCP cell, if its values name a host. The
// client's own cells are one device, so its MAC vouches for them.
func dhcpChips(cells []string, col int, known func(string) bool) []string {
	if !dhcpClientCol(col) && col != dhcpColRelay && col != dhcpColServer {
		return nil
	}
	if col >= len(cells) || cells[col] == "" {
		return nil
	}
	values := []string{cells[col]}
	if col == dhcpColAddress {
		values = strings.Split(cells[col], dhcpArrow)
	}
	if dhcpClientCol(col) && known(cells[dhcpColMAC]) || slices.ContainsFunc(values, known) {
		return values
	}
	return nil
}

// openDHCPHost shows the host a DHCP chip names, falling back to the client
// for its own cells: an address it has not taken yet names no host.
func (w *window) openDHCPHost(cells []string, col int, label string) {
	if !w.openHost(label) && dhcpClientCol(col) {
		w.openHost(cells[dhcpColMAC])
	}
}

// wireDHCP opens the messages of a row on double-click or from its menu.
func (w *window) wireDHCP() {
	g := w.dhcp
	open := func(row int) {
		if row < 0 || row >= len(g.rows) {
			return
		}
		if x := w.dhcpLog.byID[g.rows[row].id]; x != nil {
			w.dhcpDetails(x)
		}
	}
	menu := g.rawMenu(func(s string) { w.app.SetClipboard(s) })
	g.t.OnActivate = open
	g.t.Chips = func(row, col int) []string {
		if row < 0 || row >= len(g.rows) {
			return nil
		}
		return dhcpChips(g.rows[row].cells, col, func(ref string) bool { return w.hostRowFor(ref) >= 0 })
	}
	g.t.OnChipClick = func(row, col int, label string) {
		if row >= 0 && row < len(g.rows) {
			w.openDHCPHost(g.rows[row].cells, col, label)
		}
	}
	g.t.OnMenu = func(row int) []ui.MenuItem {
		items := menu(row)
		if items == nil {
			return nil
		}
		mac := g.rows[row].cells[dhcpColMAC]
		return append([]ui.MenuItem{{Label: "Details...", Do: func() { open(row) }},
			{Label: "Show in Hosts", Disabled: w.hostRowFor(mac) < 0, Do: func() { w.openHost(mac) }},
			{Separator: true}}, items...)
	}
}

// dhcpDetails lists every captured message of x.
func (w *window) dhcpDetails(x *dhcpExchange) {
	t := &ui.Table{Columns: slices.Clone(dhcpMessageColumns)}
	t.Len = func() int { return len(x.events) }
	t.Cell = func(r, c int) string { return dhcpMessageCells(x.events[r])[c] }
	titles := make([]string, len(dhcpMessageColumns))
	for i, c := range dhcpMessageColumns {
		titles[i] = c.Title
	}
	t.OnMenu = func(row int) []ui.MenuItem {
		if row < 0 || row >= len(x.events) {
			return nil
		}
		return copyCellItems(t, titles, dhcpMessageCells(x.events[row]), w.app.SetClipboard)
	}
	(&ui.Dialog{Title: x.title(), Body: &tableBody{t}, BodySize: ui.Size{W: 900, H: 360},
		Left:  []ui.DialogButton{{Label: "Copy All", Keep: true, Do: func() { w.app.SetClipboard(x.text()) }}},
		Right: []ui.DialogButton{{Label: "Close", Default: true, Cancel: true}}}).Open(w.app)
}
