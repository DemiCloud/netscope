package netinfo

import "testing"

func TestParseJournalJSON(t *testing.T) {
	in := `{"__REALTIME_TIMESTAMP":"1767225600000000","SYSLOG_IDENTIFIER":"NetworkManager","PRIORITY":"6","MESSAGE":"dhcp4 (eth0): state changed new lease, address=192.0.2.10"}
{"__REALTIME_TIMESTAMP":"1767225660000000","_SYSTEMD_UNIT":"systemd-networkd.service","PRIORITY":"4","MESSAGE":"eth0: link lost"}
{"__REALTIME_TIMESTAMP":"1767225661000000","PRIORITY":"6","MESSAGE":[1,2,3]}
not json
`
	got := parseJournalJSON(in, 0)
	if len(got) != 2 {
		t.Fatalf("got %+v", got)
	}
	if got[0].Source != "systemd-networkd.service" || got[0].Level != "Warning" || got[0].Time != "2026-01-01T00:01:00Z" {
		t.Errorf("newest first: %+v", got[0])
	}
	if got[1].Level != "Information" || got[1].Log != "journal" {
		t.Errorf("entry 1: %+v", got[1])
	}
	if n := len(parseJournalJSON(in, 1)); n != 1 {
		t.Errorf("max not applied: %d", n)
	}
}
