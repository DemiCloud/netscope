package guidg

import (
	"testing"

	"github.com/DemiCloud/DemiGlass/ui"
	"github.com/demicloud/net-scope/internal/config"
	"github.com/demicloud/net-scope/internal/scan"
)

func TestSelectProfileFollowsToolbar(t *testing.T) {
	w := &window{cfg: config.Default()}
	w.selectProfile("socks-safe remote scan")
	if w.activeProfile != "SOCKS-safe remote scan" || !w.proxyOn || w.preset.Selected != presetIndex(scan.ThrottlePolite) {
		t.Fatalf("%q proxy=%v preset=%d", w.activeProfile, w.proxyOn, w.preset.Selected)
	}
	w.selectProfile("Fast sweep")
	if w.proxyOn || w.preset.Selected != presetIndex(scan.ThrottleAggressive) {
		t.Fatalf("proxy=%v preset=%d", w.proxyOn, w.preset.Selected)
	}
	w.selectProfile("nope")
	if w.activeProfile != "" {
		t.Fatalf("unknown profile kept: %q", w.activeProfile)
	}
}

func TestProfileScanConfig(t *testing.T) {
	w := &window{cfg: config.Default()}
	cfg, ok := w.profileScanConfig(w.cfg)
	if !ok || cfg.Scan.Concurrency != 256 {
		t.Fatal("no profile must pass through")
	}
	w.selectProfile("Production-safe")
	cfg, ok = w.profileScanConfig(w.cfg)
	if !ok || cfg.Scan.Concurrency != 16 || w.cfg.Scan.Concurrency != 256 {
		t.Fatalf("ok=%v conc=%d base=%d", ok, cfg.Scan.Concurrency, w.cfg.Scan.Concurrency)
	}
	w.selectProfile("Passive-only")
	if _, ok := w.profileScanConfig(w.cfg); ok {
		t.Fatal("passive-only profile allowed a scan")
	}
}

func TestProfileMenu(t *testing.T) {
	w := &window{cfg: config.Default()}
	w.selectProfile("Fast sweep")
	items := w.profileMenu()
	if len(items) != 5+1+2 || !items[0].Radio || items[0].Checked {
		t.Fatalf("%d items", len(items))
	}
	if !items[2].Checked || items[1].Checked {
		t.Fatal("active profile not marked")
	}
}

func TestProfileFormRoundTrip(t *testing.T) {
	p := config.BuiltinProfiles()[3]
	b := &profileForm{}
	b.load(config.NewProfileForm(p))
	if !b.proxy || b.preset != presetIndex(scan.ThrottlePolite) {
		t.Fatalf("%+v", b)
	}
	b.concurrency.Text = "8"
	got, err := b.form().Parse()
	if err != nil || got.Concurrency != 8 || !got.UseProxy || got.Name != p.Name {
		t.Fatalf("%v %+v", err, got)
	}
	b.timeout.Text = "soon"
	if _, err := b.form().Parse(); err == nil {
		t.Fatal("bad timeout accepted")
	}
}

func TestProfilesBodyRefresh(t *testing.T) {
	w := &window{cfg: config.Default()}
	b := &profilesBody{w: w, list: ui.List{Selected: 99}}
	b.refresh()
	if len(b.list.Items) != 5 || b.list.Selected != 4 || b.list.Items[0] != "Passive-only (passive only)" {
		t.Fatalf("%v sel=%d", b.list.Items, b.list.Selected)
	}
	if got := b.editable(); len(got) != 5 || len(w.cfg.Profiles) != 0 {
		t.Fatal("editable must copy without materialising built-ins")
	}
}

func TestStateKeepsActiveProfile(t *testing.T) {
	dir := t.TempDir()
	config.SaveState(dir, config.State{ActiveProfile: "Fast sweep"})
	if got := config.LoadState(dir).ActiveProfile; got != "Fast sweep" {
		t.Fatalf("got %q", got)
	}
}
