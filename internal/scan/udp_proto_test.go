package scan

import (
	"bytes"
	"math/rand"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func TestBuildDNSQuery(t *testing.T) {
	q, err := buildDNSQuery(0x1234, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	want := []byte{0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0,
		7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1}
	if !bytes.Equal(q, want) {
		t.Errorf("query = % x", q)
	}
	if _, err := buildDNSQuery(1, "bad..name"); err == nil {
		t.Error("expected error for empty label")
	}
}

func TestParseDNSResponse(t *testing.T) {
	// header only plus question for example.com A, one A answer.
	resp := func(id uint16, flags uint16, an byte) []byte {
		b := []byte{byte(id >> 8), byte(id), byte(flags >> 8), byte(flags), 0, 1, 0, an, 0, 0, 0, 0,
			7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1}
		if an > 0 {
			b = append(b, 0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1)
		}
		return b
	}
	tests := []struct {
		name    string
		buf     []byte
		wantErr bool
		ra      bool
		rcode   uint8
		answers int
	}{
		{"answer RA", resp(7, 0x8180, 1), false, true, 0, 1},
		{"nxdomain no RA", resp(7, 0x8103, 0), false, false, 3, 0},
		{"refused", resp(7, 0x8185, 0), false, true, 5, 0},
		{"id mismatch", resp(8, 0x8180, 1), true, false, 0, 0},
		{"not a response", resp(7, 0x0100, 0), true, false, 0, 0},
		{"wrong opcode", resp(7, 0xA980, 0), true, false, 0, 0},
		{"short", []byte{0, 7, 0x81}, true, false, 0, 0},
		{"empty", nil, true, false, 0, 0},
		{"truncated answer", resp(7, 0x8180, 1)[:40], true, false, 0, 0},
	}
	for _, tc := range tests {
		got, err := parseDNSResponse(tc.buf, 7)
		if (err != nil) != tc.wantErr {
			t.Errorf("%s: err = %v", tc.name, err)
			continue
		}
		if err == nil && (got.RecursionAvailable != tc.ra || got.RCode != tc.rcode || got.Answers != tc.answers) {
			t.Errorf("%s: got %+v", tc.name, got)
		}
	}
}

func TestParseDNSResponsePacked(t *testing.T) {
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: 9, Response: true, RecursionAvailable: true}}
	b, _ := m.Pack()
	if r, err := parseDNSResponse(b, 9); err != nil || !r.RecursionAvailable {
		t.Errorf("%+v %v", r, err)
	}
}

func ntpResp(mode, vn, stratum byte, ref []byte, origin [8]byte) []byte {
	b := make([]byte, 48)
	b[0] = vn<<3 | mode
	b[1] = stratum
	copy(b[12:16], ref)
	copy(b[24:32], origin[:])
	return b
}

func TestBuildNTPRequest(t *testing.T) {
	p, x, err := buildNTPRequest()
	if err != nil {
		t.Fatal(err)
	}
	if len(p) != 48 || p[0] != 0x23 || !bytes.Equal(p[40:48], x[:]) {
		t.Errorf("bad request % x", p)
	}
}

func TestParseNTPResponse(t *testing.T) {
	x := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	other := [8]byte{9, 9, 9, 9, 9, 9, 9, 9}
	tests := []struct {
		name    string
		buf     []byte
		wantErr bool
		want    ntpReply
	}{
		{"stratum 2", ntpResp(4, 4, 2, []byte{192, 0, 2, 7}, x), false, ntpReply{Version: 4, Stratum: 2, RefID: "192.0.2.7"}},
		{"stratum 1 GPS", ntpResp(4, 3, 1, []byte("GPS\x00"), x), false, ntpReply{Version: 3, Stratum: 1, RefID: "GPS"}},
		{"kiss of death", ntpResp(4, 4, 0, []byte("RATE"), x), false, ntpReply{Version: 4, RefID: "RATE", KissCode: true}},
		{"wrong mode (client)", ntpResp(3, 4, 2, []byte{1, 1, 1, 1}, x), true, ntpReply{}},
		{"mode 7 private", ntpResp(7, 2, 2, []byte{1, 1, 1, 1}, x), true, ntpReply{}},
		{"origin mismatch", ntpResp(4, 4, 2, []byte{1, 1, 1, 1}, other), true, ntpReply{}},
		{"version 0", ntpResp(4, 0, 2, []byte{1, 1, 1, 1}, x), true, ntpReply{}},
		{"stratum 16", ntpResp(4, 4, 16, []byte{1, 1, 1, 1}, x), true, ntpReply{}},
		{"short", ntpResp(4, 4, 2, nil, x)[:47], true, ntpReply{}},
	}
	for _, tc := range tests {
		got, err := parseNTPResponse(tc.buf, x)
		if (err != nil) != tc.wantErr {
			t.Errorf("%s: err = %v", tc.name, err)
			continue
		}
		if err == nil && got != tc.want {
			t.Errorf("%s: got %+v want %+v", tc.name, got, tc.want)
		}
	}
}

func TestTFTP(t *testing.T) {
	rrq := buildTFTPRRQ("a.bin")
	if want := []byte{0, 1, 'a', '.', 'b', 'i', 'n', 0, 'o', 'c', 't', 'e', 't', 0}; !bytes.Equal(rrq, want) {
		t.Errorf("rrq = % x", rrq)
	}
	if want := []byte{0, 5, 0, 0, 'p', 'r', 'o', 'b', 'e', 0}; !bytes.Equal(buildTFTPError(), want) {
		t.Errorf("err = % x", buildTFTPError())
	}
	n1, _ := randomTFTPName()
	n2, _ := randomTFTPName()
	if n1 == n2 || len(n1) < 10 {
		t.Errorf("names %q %q", n1, n2)
	}
	tests := []struct {
		name    string
		buf     []byte
		wantErr bool
		want    tftpReply
	}{
		{"file not found", []byte{0, 5, 0, 1, 'N', 'o', 't', ' ', 'f', 'o', 'u', 'n', 'd', 0}, false, tftpReply{Opcode: 5, ErrCode: 1, ErrMsg: "Not found"}},
		{"error no terminator", []byte{0, 5, 0, 2, 'x'}, false, tftpReply{Opcode: 5, ErrCode: 2, ErrMsg: "x"}},
		{"data", append([]byte{0, 3, 0, 1}, make([]byte, 512)...), false, tftpReply{Opcode: 3, Block: 1}},
		{"ack opcode", []byte{0, 4, 0, 0}, true, tftpReply{}},
		{"wrong opcode 1", []byte{0, 1, 0, 0, 0}, true, tftpReply{}},
		{"short", []byte{0, 5, 0}, true, tftpReply{}},
		{"empty", nil, true, tftpReply{}},
	}
	for _, tc := range tests {
		got, err := parseTFTPResponse(tc.buf)
		if (err != nil) != tc.wantErr {
			t.Errorf("%s: err = %v", tc.name, err)
			continue
		}
		if err == nil && got != tc.want {
			t.Errorf("%s: got %+v want %+v", tc.name, got, tc.want)
		}
	}
}

// Mutated and random inputs must never panic any parser.
func TestUDPParsersPanicSafe(t *testing.T) {
	x := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	seeds := [][]byte{
		ntpResp(4, 4, 2, []byte{192, 0, 2, 7}, x),
		{0, 5, 0, 1, 'N', 'o', 0},
		{0, 3, 0, 1, 1, 2, 3},
	}
	q, _ := buildDNSQuery(7, "example.com")
	q[2] |= 0x80
	seeds = append(seeds, q)
	rng := rand.New(rand.NewSource(1))
	for _, s := range seeds {
		for i := 0; i < 2000; i++ {
			m := append([]byte(nil), s...)
			for j := 0; j < 1+rng.Intn(4); j++ {
				m[rng.Intn(len(m))] = byte(rng.Intn(256))
			}
			if rng.Intn(3) == 0 {
				m = m[:rng.Intn(len(m)+1)]
			}
			parseDNSResponse(m, 7)
			parseNTPResponse(m, x)
			parseTFTPResponse(m)
		}
	}
}
