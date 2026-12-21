# GTK GUI and dependencies

Moved verbatim from AGENTS.md. Read when touching `cmd/gui-gtk/` or go.mod.

- Build tag: `//go:build linux && gui`. Only compiled when `make linux-gui` is run.
- Uses GTK3 via `gotk3`. CGo required. Dynamically linked against system GTK libraries.
- The static Linux binary (`make linux`) does NOT include this package.
- The `gui` subcommand in the static build prints "not available in this build" and exits.
- GTK dev dependencies for building: `libgtk-3-dev libglib2.0-dev` (Debian/Ubuntu) or
  `gtk3-devel glib2-devel` (Fedora/RHEL).
- The service IPC client logic mirrors `cmd/gui-win/service.go` — same protocol, no
  GTK imports, only stdlib + `internal/scan`.

### Module / dependencies

- No network access during CI. All dependencies must already be in the module
  cache or vendor directory.
- If `golang.org/x/sync` is missing, add a `replace` directive pinning it to
  `v0.10.0` as a workaround until `go mod tidy` can run with network access.
- Use `GONOSUMDB='*'` when running `go mod tidy` in an air-gapped environment.
- Gio (`gioui.org`) has been removed from the project. Do not re-introduce it.
