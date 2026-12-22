package scan

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestReloadVendorDB(t *testing.T) {
	dir := t.TempDir()
	js := `[{"macPrefix":"02:11:22","vendorName":"Example Corp"}]`
	if err := os.WriteFile(filepath.Join(dir, OUIFileName), []byte(js), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ReloadVendorDB("") })
	ReloadVendorDB(dir)
	mac, _ := net.ParseMAC("02:11:22:33:44:55")
	if got := LookupVendor(mac); got != "Example Corp" {
		t.Errorf("vendor = %q", got)
	}
}
