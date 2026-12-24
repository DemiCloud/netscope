package guidg

import (
	"strings"
	"testing"

	"github.com/demicloud/netscope/internal/scan"
)

func TestDeviceProvenanceShown(t *testing.T) {
	var r scan.Result
	r.Device.Class = scan.IdentField{Value: "Printer", Provenance: scan.Confirmed, Evidence: "mDNS _ipp._tcp"}
	r.Device.Manufacturer = scan.IdentField{Value: "Acme", Provenance: scan.Inferred, Evidence: "MAC vendor"}
	if got := deviceLabel(r.Device); got != "Printer" {
		t.Errorf("confirmed label = %q", got)
	}
	r.Device.Class.Provenance = scan.Inferred
	if got := deviceLabel(r.Device); got != "Printer ?" {
		t.Errorf("inferred label = %q", got)
	}
	var text string
	for _, kv := range hostProps(r) {
		text += kv[0] + "=" + kv[1] + ";"
	}
	if !strings.Contains(text, "Device=Printer (inference)") || !strings.Contains(text, "Manufacturer=Acme (inference)") {
		t.Errorf("props = %s", text)
	}
}
