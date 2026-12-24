# NetScope — Agent / Contributor Instructions

Exercise independent technical judgment: when a different solution better aligns with industry
standards or formal specifications (RFCs, ISO, IEEE), raise concerns and advocate for it rather
than agreeing passively.

## Project

NetScope (binary `net-scope`, Go 1.25) is a network inspection and reconnaissance tool combining
active probing, passive signal analysis, and change detection for LAN environments. One binary per
platform from `cmd/net-scope/`; all modes are subcommands:

```text
net-scope cli    [target] [flags]   # plain-text output, all platforms
net-scope tui    [target] [flags]   # Bubbletea TUI, Linux/BSD only
net-scope gui    [target]           # native GUI: Windows or Linux GUI build
net-scope service <addr> <token>    # internal: sensor service subprocess
net-scope sensor serve|attach|pair|clients   # long-lived sensor daemon (see docs/dev/layout.md)
```

With no subcommand the platform default applies unless `default_mode` is set in `config.toml`.
Platform defaults and the full directory tree: `docs/dev/layout.md`.

## Layout

- `cmd/net-scope/`: unified entry point (build this); `cmd/cli/`, `cmd/tui/`: legacy standalone entry points
- `cmd/gui-dg/`: DemiGlass GUI, no CGo, the one GUI on Windows, Linux (X11/Wayland) and macOS (Cocoa)
- `cmd/gui-win/`: legacy native Win32 GUI, kept as the parity reference until removed (`package guiwin`, `//go:build windows`)
- `cmd/gen-ico/`, `cmd/gen-rsrc/`: generate `icon.ico` and the `.syso` (never hand-edit the `.syso`)
- `internal/scan/`: scanning, probing, discovery, wire types (`ServiceCmd`/`ServiceMsg`)
- `internal/netinfo/`: read-only OS queries (interfaces, ARP/DNS/route tables, sockets, hosts file, DHCP capture)
- `internal/config/`: TOML config and persisted UI state

## Commands

```bash
make linux         # build/net-scope_linux_amd64, static, CLI + TUI + GUI
make darwin        # build/net-scope_darwin_{arm64,amd64}, CLI + TUI + GUI
make windows       # build/net-scope_windows_amd64.exe (runs gen-resources first)
make bsd           # build/net-scope_freebsd_amd64, static, CLI + TUI (GUI untested)
make release       # stripped builds -> dist/ + checksums.txt
make test && make lint   # lint = vet + gofmt check; CI runs the same
```

- Never build into the repo root; use `make` or `go build -o build/... ./cmd/net-scope/`. `build/` and `dist/` are gitignored.
- Windows, Linux static and FreeBSD are cross-compiled from Linux with `CGO_ENABLED=0`. Only the Linux GUI build needs CGo and must be built natively.
- Only source, generated Go resources (`.syso`, embedded bytes) and checked-in data (e.g. `oui.json`) belong in the repo.

## Contributing

- Run `make test && make lint` before committing; never commit failing tests. Add tests with new logic; update or delete tests when removing functionality.
- Conventional commits: `feat:` `fix:` `refactor:` `docs:` `build:` `chore:`.
- If a change completes an item in `TODO.md`, mark it `[x]` in the same commit.
- Keep the wiki current: when a change affects documented behaviour, update `.wiki/*.md`. If `.wiki/` is missing, clone it: `git clone https://github.com/demicloud/net-scope.wiki.git .wiki`
- Every release publishes a CycloneDX SBOM (`<asset>.cdx.json`) with each binary; `make release` writes them to `dist/`, attach them to the release.
- No real names, personal emails, hostnames or home paths in code, tests, fixtures or docs.

## Maintainer workflow (agents)

- Commit after every meaningful change, including one-line fixes.
- Never push unless the user asks.

## Rules

- No CGo on Windows, Linux static or FreeBSD targets. Win32 uses `syscall.NewLazyDLL` only.
- Version is injected at link time (`-X main.version=<tag>`); the variable is `var version = "dev"` in `cmd/net-scope/main.go`.
- `config.Load()` returns defaults silently and never writes a starter file.
- Do not re-introduce Gio, and do not add Fyne, Qt or another GUI framework.
- Keep layers separate; put logic in the lowest appropriate layer:
  - All network I/O, scanning, enrichment and capture lives in `internal/scan/`, reached from front-ends only through the sensor service (`scan.ServiceCmd`/`scan.ServiceMsg`), on every platform: a local child subprocess, or a long-lived daemon (`net-scope sensor serve`, `internal/sensor/`) reached over SSH or mutual TLS. No front-end opens sockets or probes directly.
  - The daemon opens no network listener unless `listen` is configured, never writes to a client-supplied path, and enforces host-change policy itself (`allow_host_changes`), not only in the GUI.
  - Gate front-end features on the sensor's handshake capabilities, never on the GUI's own GOOS.
  - OS system queries and passive capture go in `internal/netinfo/`, not `internal/scan/`.
  - `internal/scan/` is the single source of truth for wire protocol types; never duplicate them in a front-end.
  - Display logic (layouts, colours, fonts, widget state) lives in the front-end package only, never in `internal/`.
  - The service IPC client (`service.go` in a front-end) imports no GUI packages, only stdlib and `internal/scan`.
  - Config parsing and defaults live in `internal/config/`; front-ends only call `Load()` / `SaveTo()`.
  - No Win32 code outside `cmd/gui-win/`; GUI code lives in `cmd/gui-dg/` on the DemiGlass toolkit only.
- New feature order: implement in `internal/scan/`, expose via `ServiceCmd`/`ServiceMsg`, wire into the front-end last.

## Read when relevant

| When | Read |
| --- | --- |
| Touching `cmd/gui-win/` (framework/app split, snapshot dialogs, UI state persistence) | `docs/dev/win32-gui.md` |
| Touching go.mod or offline builds | `docs/dev/deps.md` |
| Navigating `cmd/`, or changing platform default modes | `docs/dev/layout.md` |
