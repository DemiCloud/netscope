# Layout and platform defaults

Moved verbatim from AGENTS.md. Read when navigating cmd/ or changing default-mode behaviour.

When run with **no subcommand**, the platform default is used unless
`default_mode` is set in `config.toml`:

| Platform | Default mode | Notes |
| --- | --- | --- |
| Windows (terminal) | `cli` | `AttachConsole` succeeds |
| Windows (double-click) | `gui` | No parent console |
| Linux (static build) | `cli` | Override via `default_mode = "tui"` in config; no GUI in static binary |
| Linux (GUI build) | `cli` | Override via `default_mode = "gui"` or `"tui"` in config |
| FreeBSD / BSD | `cli` | GUI subcommand not available; TUI is the interactive interface |

The old `cmd/cli/` and `cmd/tui/` entry points still exist and are buildable
in isolation, but **the canonical entry point is `cmd/net-scope/`**.

`cmd/gui-win/` is the **primary Windows GUI** — native Win32 controls, no CGo,
no framework dependencies. This is the active development path.

`cmd/gui-gtk/` is the **optional Linux GUI** — GTK3, CGo required, dynamically
linked. Only included when built with the `gui` build tag (`make linux-gui`).
The standard static Linux binary does not include the GUI subcommand.

## Repository layout

```text
cmd/
  net-scope/          ← unified entry point (build this)
    main.go           ← InitVendorDB + calls run()
    cli.go            ← runCLI() — all platforms
    tui_notwindows.go ← runTUI() — Linux/BSD only (!windows build tag)
    dispatch_windows.go  ← subcommand dispatch; AttachConsole heuristic for default
    dispatch_linux_gui.go   ← subcommand dispatch for Linux GUI build (linux,gui tag)
    dispatch_other.go       ← subcommand dispatch; CLI default for Linux static + BSD
  gui-win/            ← package guiwin — Win32 GUI (Windows only, primary graphical target)
    fw_win32.go       ← Win32 types, constants, DLL procs, thin wrappers (no app logic)
    fw_dialog.go      ← modal loop, registerDialogClass, ctlColorDialog helper
    fw_listview.go    ← ListView helpers
    win32.go          ← app constants: WM_APP IDs, IDC_*, IDM_*, isElevated()
    main.go           ← Run(version, target string); LockOSThread
    ui.go             ← main window WndProc, layout, menus
    service.go        ← sensor service IPC client (no Win32 imports; reusable)
    (other app files: dialog.go, dialog_host.go, listview.go, crash.go, icon.go)
  gui-gtk/            ← package guigtk — GTK3 GUI (Linux only, build tag: linux,gui)
    main.go           ← Run(version, target string)
    ui.go             ← GTK window, widgets, event loop
    (service.go is shared from cmd/gui-win/service.go logic — or duplicated minimally)
  gen-ico/            ← go run ./cmd/gen-ico/ → cmd/gui-win/icon.ico
  gen-rsrc/           ← go run ./cmd/gen-rsrc/ → cmd/gui-win/resource_windows_amd64.syso
  cli/                ← standalone CLI (legacy, keep for reference)
  tui/                ← standalone TUI (legacy, keep for reference)
internal/
  config/             ← TOML config; Load() never auto-writes on first run
  scan/               ← active scanning library: probing, discovery, wire types (ServiceCmd/ServiceMsg)
  netinfo/            ← OS system queries: interfaces, ARP/DNS/route tables, sockets, hosts file,
                         DHCP capture, elevation check, private-network utility
  sensor/             ← long-lived sensor daemon and the ways to reach it
    daemon.go         ← Config (listen, socket_group, allow_host_changes, passive, state_dir), Serve (unix socket)
    attach.go         ← `sensor attach`: stdio bridge to the daemon socket (used over SSH)
    ssh.go            ← DialSSH: system ssh client, BatchMode, marker line, host validation
    identity.go       ← persistent ECDSA key, SPKI SHA-256 pin
    pairing.go        ← Store: paired clients, one-time tokens, pairing URI (netscope://)
    tls.go            ← mutual-TLS listener and client, pairing handshake, rate limit, SOCKS5
    socket_*.go       ← per-OS socket helpers (stale-socket check, socket_group)
    winsvc*.go        ← Windows service wrapper (x/sys/windows/svc); stubs elsewhere
packaging/            ← service-manager files: systemd unit, FreeBSD/OPNsense rc.d script, launchd plist
                         (Windows service is `net-scope sensor install`, no file)
```

`cmd/net-scope/sensor.go` implements `net-scope sensor serve|attach|pair|clients|install|uninstall`
and is dispatched from all three `dispatch_*.go`. Wire types and the engine (`Engine`, `Hub`,
sessions) stay in `internal/scan/`; `internal/sensor/` only holds transports, identity and pairing.
