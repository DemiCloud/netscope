package scan

import "testing"

func TestIdentifyConfirmedBeatsInferred(t *testing.T) {
	r := Result{
		Vendor:    "Example Networks",
		OpenPorts: []int{9100},
		Services:  []ServiceInfo{{Source: "mdns", Type: "_ipp._tcp", Details: []string{"usb_MFG=Acme", "ty=Acme LaserWriter 9"}}},
	}
	d := identify(r)
	if d.Class.Value != ClassPrinter || d.Class.Provenance != Confirmed {
		t.Fatalf("class = %+v", d.Class)
	}
	if d.Manufacturer.Value != "Acme" || d.Manufacturer.Provenance != Confirmed {
		t.Fatalf("manufacturer = %+v", d.Manufacturer)
	}
	if d.Model.Value != "Acme LaserWriter 9" || d.Model.Provenance != Confirmed {
		t.Fatalf("model = %+v", d.Model)
	}
}

func TestIdentifyInferredFromPortsVendorOS(t *testing.T) {
	d := identify(Result{OpenPorts: []int{9100}, Vendor: "Brother Industries"})
	if d.Class.Value != ClassPrinter || d.Class.Provenance != Inferred {
		t.Fatalf("class = %+v", d.Class)
	}
	if d.Manufacturer.Value != "Brother Industries" || d.Manufacturer.Provenance != Inferred || d.Manufacturer.Evidence != "MAC vendor" {
		t.Fatalf("manufacturer = %+v", d.Manufacturer)
	}
	if d.Model.Value != "" {
		t.Fatalf("model must stay unknown, got %+v", d.Model)
	}
	w := identify(Result{OS: OSWindows})
	if w.Class.Value != ClassWindowsPC || w.Class.Provenance != Inferred {
		t.Fatalf("windows = %+v", w.Class)
	}
}

func TestIdentifyRouterFromSSDPAndTV(t *testing.T) {
	d := identify(Result{Services: []ServiceInfo{{Source: "ssdp", Type: "urn:schemas-upnp-org:device:InternetGatewayDevice:1"}}})
	if d.Class.Value != ClassRouter || d.Class.Provenance != Confirmed {
		t.Fatalf("router = %+v", d.Class)
	}
	tv := identify(Result{Services: []ServiceInfo{{Source: "mdns", Type: "_googlecast._tcp", Details: []string{"md=Acme TV 4K"}}}})
	if tv.Class.Value != ClassSmartTV || tv.Model.Value != "Acme TV 4K" {
		t.Fatalf("tv = %+v", tv)
	}
}

func TestIdentifyUnknown(t *testing.T) {
	if identify(Result{}).Known() {
		t.Fatal("empty result must be unknown")
	}
}

func TestBrandIsWholeWord(t *testing.T) {
	if brandIn("Whirlpool dishwasher") != "" || brandIn("Linux 5.4 HP LaserJet") != "HP" {
		t.Fatal("brand matching must be whole-word")
	}
}

func TestIdentifyGatewayIsInferredRouter(t *testing.T) {
	d := identify(Result{IsGateway: true})
	if d.Class.Value != ClassRouter || d.Class.Provenance != Inferred {
		t.Fatalf("got %+v", d.Class)
	}
	d = identify(Result{IsGateway: true, OpenPorts: []int{9100}})
	if d.Class.Value != ClassRouter {
		t.Errorf("gateway should outrank a print port, got %q", d.Class.Value)
	}
}
