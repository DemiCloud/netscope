# Layout and platform defaults

Moved verbatim from AGENTS.md. Read when navigating cmd/ or changing default-mode behaviour.

When run with **no subcommand**, the platform default is used unless
`default_mode` is set in `config.toml`:

| Platform | Default mode | Notes |
| --- | --- | --- |
| Windows | `gui` | A console made for us alone (double-click) is freed first |
| Linux, macOS | `gui` | Only with a display (`DISPLAY`/`WAYLAND_DISPLAY`) and no `SSH_CONNECTION`; otherwise the help is printed |
| FreeBSD / BSD | help | TUI is the interactive interface; the GUI is untested there |

`default_mode` accepts `gui`, `tui` or `scan`. Commands: `gui`, `scan`, `tui`, `sensor`, `status`, `help`;
a target without `scan` is an error. Dispatch is `commands.go`; help text is `help.go`.

The old `cmd/cli/` and `cmd/tui/` entry points still exist and are buildable
in isolation, but **the canonical entry point is `cmd/netscope/`**.

`cmd/gui-dg/` is **the GUI** on every platform — the DemiGlass toolkit (Win32,
X11, Wayland and Cocoa backends), no CGo, one static binary.

## Repository layout

```text
cmd/
  netscope/          ← unified entry point (build this)
    main.go           ← InitVendorDB + calls run()
    cli.go            ← runCLI() — all platforms
    tui_notwindows.go ← runTUI() — Linux/BSD only (!windows build tag)
    dispatch_windows.go  ← subcommand dispatch; console-sharing heuristic for default
    dispatch_other.go       ← subcommand dispatch; CLI default for Linux, macOS and BSD
  gui-dg/             ← package guidg — DemiGlass GUI (all platforms, no CGo)
  gen-ico/            ← go run ./cmd/gen-ico/ → cmd/netscope/icon.ico
  gen-rsrc/           ← go run ./cmd/gen-rsrc/ → cmd/netscope/resource_windows_amd64.syso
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
                         (Windows service is `netscope sensor install`, no file)
```

`cmd/netscope/sensor.go` implements `netscope sensor serve|attach|pair|clients|install|uninstall`
and is dispatched from all three `dispatch_*.go`. Wire types and the engine (`Engine`, `Hub`,
sessions) stay in `internal/scan/`; `internal/sensor/` only holds transports, identity and pairing.
