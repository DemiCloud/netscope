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
	return strings.Join(out, " \u2192 ")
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

// rawText is every message of the exchange, one tab-separated line each.
func (x *dhcpExchange) rawText() string {
	lines := make([]string, len(x.events))
	for i, e := range x.events {
		lines[i] = strings.Join(dhcpMessageCells(e), "\t")
	}
	return strings.Join(lines, "\n")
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
	g.t.OnMenu = func(row int) []ui.MenuItem {
		items := menu(row)
		if items == nil {
			return nil
		}
		return append([]ui.MenuItem{{Label: "Details...", Do: func() { open(row) }}, {Separator: true}}, items...)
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
		return copyCellItems(titles, dhcpMessageCells(x.events[row]), w.app.SetClipboard)
	}
	title := "DHCP " + x.events[0].ClientMAC
	if h := x.cells()[2]; h != "" {
		title += " (" + h + ")"
	}
	(&ui.Dialog{Title: title, Body: &tableBody{t}, BodySize: ui.Size{W: 900, H: 360},
		Left:  []ui.DialogButton{{Label: "Copy All", Keep: true, Do: func() { w.app.SetClipboard(x.rawText()) }}},
		Right: []ui.DialogButton{{Label: "Close", Default: true, Cancel: true}}}).Open(w.app)
}
