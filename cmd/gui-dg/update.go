package guidg

import (
	"context"
	"os"
	"path/filepath"
	"time"

	"github.com/DemiCloud/DemiGlass/ui"

	"github.com/demicloud/netscope/internal/update"
)

// checkUpdate asks GitHub for the latest release once and, if it is newer than
// this GUI, shows a notice. It only reports; `netscope update` installs. It
// runs in the front-end because it must work with no sensor connected and
// probes nothing on the network under inspection.
func (w *window) checkUpdate() {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	rel, err := (&update.Client{}).Latest(ctx)
	if err != nil || !update.Newer(w.version, rel.Tag) {
		return
	}
	w.app.Post(func() {
		w.newRel = rel.Tag
		w.menu.Menus = w.menus()
		w.app.Toast("NetScope " + rel.Tag + " is available")
	})
}

// updateItems is the Help menu entry shown once a newer release is known.
func (w *window) updateItems() []ui.MenuItem {
	if w.newRel == "" {
		return nil
	}
	return []ui.MenuItem{
		{Label: "Update Available: " + w.newRel, Do: func() {
			w.app.Toast(updateHint(w.newRel))
		}},
		{Separator: true},
	}
}

// updateHint says how to install tag: `netscope update`, or the package
// manager that owns this binary.
func updateHint(tag string) string {
	if exe, err := os.Executable(); err == nil {
		if exe, err = filepath.EvalSymlinks(exe); err == nil {
			if m := update.ManagedBy(exe); m != "" {
				return "Update " + tag + " with " + m
			}
		}
	}
	return "Run 'netscope update' to install " + tag
}
