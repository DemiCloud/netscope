package netinfo

import (
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	ipHeaderMinLen = 20
	udpHeaderLen   = 8
	dhcpBootpPort  = 67 // server port; clients send to 67, receive from 67
	dhcpClientPort = 68
	dhcpMinLen     = 236        // minimum BOOTP/DHCP payload (without options)
	dhcpMagic      = 0x63825363 // RFC 2131 magic cookie
	ipProtoUDP     = 17
)

// ---------------------------------------------------------------------------
// DHCPEvent — one observed DHCP message on the wire
// ---------------------------------------------------------------------------

// DHCPMsgType mirrors RFC 2132 option 53 values.
type DHCPMsgType uint8

const (
	DHCPDiscover DHCPMsgType = 1
	DHCPOffer    DHCPMsgType = 2
	DHCPRequest  DHCPMsgType = 3
	DHCPDecline  DHCPMsgType = 4
	DHCPAck      DHCPMsgType = 5
	DHCPNak      DHCPMsgType = 6
	DHCPRelease  DHCPMsgType = 7
	DHCPInform   DHCPMsgType = 8
)

func (t DHCPMsgType) String() string {
	switch t {
	case DHCPDiscover:
		return "DISCOVER"
	case DHCPOffer:
		return "OFFER"
	case DHCPRequest:
		return "REQUEST"
	case DHCPDecline:
		return "DECLINE"
	case DHCPAck:
		return "ACK"
	case DHCPNak:
		return "NAK"
	case DHCPRelease:
		return "RELEASE"
	case DHCPInform:
		return "INFORM"
	default:
		return fmt.Sprintf("TYPE(%d)", uint8(t))
	}
}

// DHCPEvent describes one DHCP packet seen on the wire.
type DHCPEvent struct {
	Time        time.Time   `json:"time"`
	Type        DHCPMsgType `json:"type"`
	XID         uint32      `json:"xid"`                    // transaction ID (links request → reply)
	ClientMAC   string      `json:"client_mac"`             // chaddr field (6-byte MAC as string)
	ClientIP    string      `json:"client_ip"`              // ciaddr (already has a lease) or 0.0.0.0
	OfferedIP   string      `json:"offered_ip"`             // yiaddr (address offered/acked by server)
	ServerIP    string      `json:"server_ip"`              // option 54 (DHCP Server Identifier)
	Hostname    string      `json:"hostname"`               // option 12 (Client Hostname)
	RequestedIP string      `json:"requested_ip"`           // option 50 (Requested IP Address)
	ParamReq    string      `json:"param_req,omitempty"`    // option 55 (Parameter Request List), comma-separated codes in client order
	VendorClass string      `json:"vendor_class,omitempty"` // option 60 (Vendor Class Identifier), e.g. "MSFT 5.0"
	Relay       string      `json:"relay,omitempty"`        // giaddr: the relay agent's address, on the client's subnet
	SrcIP       string      `json:"src_ip,omitempty"`       // IP header source of the captured packet
	DstIP       string      `json:"dst_ip,omitempty"`       // IP header destination
	SubnetMask  string      `json:"subnet_mask,omitempty"`  // option 1
	Routers     []string    `json:"routers,omitempty"`      // option 3
	DNS         []string    `json:"dns,omitempty"`          // option 6
	LeaseSecs   uint32      `json:"lease_secs,omitempty"`   // option 51; 0xffffffff is for ever
	Iface       string      `json:"iface,omitempty"`        // interface a DHCP test heard the offer on
}

// ---------------------------------------------------------------------------
// DHCP packet parser
// ---------------------------------------------------------------------------

// parseDHCPPacket extracts a DHCPEvent from a raw IP packet.
// Returns (event, true) if the packet is a valid DHCP message.
func parseDHCPPacket(pkt []byte) (DHCPEvent, bool) {
	// Parse IP header.
	if len(pkt) < ipHeaderMinLen {
		return DHCPEvent{}, false
	}
	ihl := int(pkt[0]&0x0F) * 4
	if ihl < ipHeaderMinLen || len(pkt) < ihl+udpHeaderLen {
		return DHCPEvent{}, false
	}
	proto := pkt[9]
	if proto != ipProtoUDP {
		return DHCPEvent{}, false
	}

	// Parse UDP header.
	udp := pkt[ihl:]
	srcPort := binary.BigEndian.Uint16(udp[0:2])
	dstPort := binary.BigEndian.Uint16(udp[2:4])
	if !isDHCPPort(srcPort, dstPort) {
		return DHCPEvent{}, false
	}

	ev, ok := parseDHCPPayload(udp[udpHeaderLen:])
	if ok {
		ev.SrcIP = net.IP(pkt[12:16]).String()
		ev.DstIP = net.IP(pkt[16:20]).String()
	}
	return ev, ok
}

// parseDHCPPayload decodes the UDP payload of a DHCP message.
func parseDHCPPayload(payload []byte) (DHCPEvent, bool) {
	if len(payload) < dhcpMinLen {
		return DHCPEvent{}, false
	}

	// BOOTP/DHCP fixed fields:
	//  0     op (1=request/client, 2=reply/server)
	//  1     htype
	//  2     hlen
	//  3     hops
	//  4-7   xid
	//  8-9   secs
	// 10-11  flags
	// 12-15  ciaddr
	// 16-19  yiaddr
	// 20-23  siaddr
	// 24-27  giaddr
	// 28-43  chaddr (16 bytes, only first 6 used for Ethernet)
	// 44-107 sname
	// 108-235 file
	// 236+   options (magic cookie + TLV)

	xid := binary.BigEndian.Uint32(payload[4:8])
	ciaddr := net.IP(payload[12:16]).String()
	yiaddr := net.IP(payload[16:20]).String()
	hlen := payload[2]
	if hlen > 16 {
		hlen = 16
	}
	mac := net.HardwareAddr(payload[28 : 28+hlen]).String()

	// Check magic cookie.
	if len(payload) < 240 {
		return DHCPEvent{}, false
	}
	if binary.BigEndian.Uint32(payload[236:240]) != dhcpMagic {
		return DHCPEvent{}, false
	}

	// Parse options TLV.
	var (
		msgType     DHCPMsgType
		serverID    string
		hostname    string
		requestedIP string
		paramReq    string
		vendorClass string
		mask        string
		routers     []string
		dns         []string
		leaseSecs   uint32
	)
	opts := payload[240:]
	for i := 0; i < len(opts); {
		code := opts[i]
		if code == 255 { // END
			break
		}
		if code == 0 { // PAD
			i++
			continue
		}
		if i+1 >= len(opts) {
			break
		}
		length := int(opts[i+1])
		if i+2+length > len(opts) {
			break
		}
		val := opts[i+2 : i+2+length]
		switch code {
		case 53: // DHCP Message Type
			if length >= 1 {
				msgType = DHCPMsgType(val[0])
			}
		case 54: // Server Identifier
			if length == 4 {
				serverID = net.IP(val).String()
			}
		case 1: // Subnet Mask
			if length == 4 {
				mask = net.IP(val).String()
			}
		case 3: // Router
			routers = ipv4List(val)
		case 6: // Domain Name Server
			dns = ipv4List(val)
		case 51: // IP Address Lease Time
			if length == 4 {
				leaseSecs = binary.BigEndian.Uint32(val)
			}
		case 12: // Host Name
			hostname = string(val)
		case 55: // Parameter Request List
			codes := make([]string, len(val))
			for j, b := range val {
				codes[j] = strconv.Itoa(int(b))
			}
			paramReq = strings.Join(codes, ",")
		case 60: // Vendor Class Identifier
			vendorClass = string(val)
		case 50: // Requested IP Address
			if length == 4 {
				requestedIP = net.IP(val).String()
			}
		}
		i += 2 + length
	}

	if msgType == 0 {
		return DHCPEvent{}, false // not a DHCP packet (plain BOOTP)
	}

	zero := "0.0.0.0"
	relay := net.IP(payload[24:28]).String()
	if relay == zero {
		relay = ""
	}
	if yiaddr == zero {
		yiaddr = ""
	}
	if ciaddr == zero {
		ciaddr = ""
	}

	return DHCPEvent{
		Time:        time.Now(),
		Type:        msgType,
		XID:         xid,
		ClientMAC:   mac,
		ClientIP:    ciaddr,
		OfferedIP:   yiaddr,
		ServerIP:    serverID,
		Hostname:    hostname,
		RequestedIP: requestedIP,
		ParamReq:    paramReq,
		VendorClass: vendorClass,
		Relay:       relay,
		SubnetMask:  mask,
		Routers:     routers,
		DNS:         dns,
		LeaseSecs:   leaseSecs,
	}, true
}

// ipv4List decodes an option holding IPv4 addresses.
func ipv4List(val []byte) []string {
	var out []string
	for ; len(val) >= 4; val = val[4:] {
		out = append(out, net.IP(val[:4]).String())
	}
	return out
}

// dhcpDedup drops the second copy of a message seen by two capture paths.
// Retransmissions are seconds apart (RFC 2131 4.1), so they pass.
type dhcpDedup struct {
	mu   sync.Mutex
	seen map[dhcpKey]time.Time
}

type dhcpKey struct {
	xid uint32
	typ DHCPMsgType
	mac string
	// A relayed copy of a client's broadcast is a different message.
	relay string
}

const dhcpDupWindow = time.Second

func (d *dhcpDedup) first(ev DHCPEvent) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.seen == nil {
		d.seen = map[dhcpKey]time.Time{}
	}
	for k, at := range d.seen {
		if ev.Time.Sub(at) >= dhcpDupWindow {
			delete(d.seen, k)
		}
	}
	k := dhcpKey{ev.XID, ev.Type, ev.ClientMAC, ev.Relay}
	if _, dup := d.seen[k]; dup {
		return false
	}
	d.seen[k] = ev.Time
	return true
}

// isDHCPPort accepts client to server, server to client, and the leg between
// a relay agent and a server, which uses the server port on both ends.
func isDHCPPort(src, dst uint16) bool {
	return (src == dhcpClientPort && dst == dhcpBootpPort) ||
		(src == dhcpBootpPort && dst == dhcpBootpPort) ||
		(src == dhcpBootpPort && dst == dhcpClientPort)
}
