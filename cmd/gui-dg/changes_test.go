package guidg

import (
	"net"
	"reflect"
	"testing"

	"github.com/demicloud/net-scope/internal/scan"
)

func TestChangeRows(t *testing.T) {
	ip := net.ParseIP("192.0.2.1")
	got := changeRows([]scan.Change{
		{IP: ip, Kind: scan.ChangeNewHost},
		{IP: ip, Kind: scan.ChangePortOpened, Port: 22},
		{IP: ip, Kind: scan.ChangeMACChanged, Old: "aa:bb:cc:00:00:01", New: "aa:bb:cc:00:00:02"},
	})
	want := [][]string{
		{"new host", "192.0.2.1", "Host appeared"},
		{"port opened", "192.0.2.1", "Port 22 opened"},
		{"MAC changed", "192.0.2.1", "MAC aa:bb:cc:00:00:01 -> aa:bb:cc:00:00:02"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v", got)
	}
	if len(changeRows(nil)) != 0 {
		t.Error("empty diff must give no rows")
	}
}
