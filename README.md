# netscope

A lightweight network discovery and visibility platform for LAN environments: active probing,
passive signal analysis, device fingerprinting and change detection in a single binary per
platform, with CLI, TUI, and GUI front-ends.

NetScope is the product name; `netscope` is the command and the name used in file paths, as well as the repository and Go module name.

## Features

- **Host discovery** — ARP (batch), ICMP fallback, TCP liveness fallback
- **Port scanning** — TCP connect on a configurable port list
- **Service banner grabbing** — SSH, HTTP/HTTPS (with TLS cert info), FTP, SMTP, Telnet
- **OS fingerprinting** — multi-signal voting: SNMP → OUI → SSH banner → HTTP header → mDNS/SSDP → TCP SYN window size → ICMP TTL
- **Passive broadcast discovery** — mDNS (Zeroconf), SSDP (UPnP), WS-Discovery (WSD)
- **SNMP v2c** — queries sysDescr, sysName, sysLocation, sysContact
- **NetBIOS** name queries (UDP 137)
- **DHCP passive capture** — promiscuous raw socket capture (Windows, elevation required)
- **SOCKS5 proxy mode** — route all TCP through a proxy; disables ARP/ICMP/mDNS/SSDP/WSD/SNMP
- **OUI vendor lookup** — embedded MAC vendor database (`with_oui` build tag)
- **ARP anomaly detection** — cross-references batch ARP with the kernel ARP cache
- **Change history** — the sensor logs new and vanished devices, IP/MAC changes, service changes and network config changes; the database is opt-in (`--database`)
- **Sensor host database** — the sensor merges every host it has evidence for; the GUI Hosts tab displays it, and any GUI attached to a long-running sensor sees the same data
- **Sensor/GUI split** — the GUI only displays; a local, SSH or mutual-TLS sensor does all network work. Status tab, light/dark/system theme, and a tray icon for the sensor daemon
- **Export** — JSON and CSV

---

## Screenshots

Generated headlessly from made-up demo data (`make screenshots`).

| | GUI | TUI |
| --- | --- | --- |
| Status | ![Status](docs/img/gui-status.png) | ![Status](docs/img/tui-status.png) |
| Timeline | ![Timeline](docs/img/gui-timeline.png) | ![Timeline](docs/img/tui-timeline.png) |
| Topology | ![Topology](docs/img/gui-topology.png) | ![Topology](docs/img/tui-topology.png) |

---

## Installation

**Pre-built binaries** are attached to each GitHub release under `dist/`.

| File | Platform |
| ------ | ---------- |
| `netscope_linux_amd64.tar.gz` | Linux x86-64 (static, no dependencies) |
| `netscope_linux_arm64.tar.gz` | Linux ARM64 (static, no dependencies) |
| `netscope_windows_amd64.zip` | Windows x86-64 |
| `netscope_freebsd_amd64.tar.gz` | FreeBSD x86-64 (static, no dependencies) |

A `checksums.txt` (SHA-256) is included in each release.

---

## Quick Start

```bash
# Scan a subnet — auto-selects platform default (CLI on Linux, GUI on Windows double-click)
netscope 192.168.1.0/24

# Force CLI mode
netscope scan 192.168.1.0/24

# Terminal UI (the GUI drawn in the terminal)
netscope tui 192.168.1.0/24

# Faster scan: shorter timeout, more workers
netscope scan -t 500ms -c 512 192.168.1.0/24

# Export JSON to a file
netscope scan -f json -o results.json 192.168.1.0/24

# Route all TCP through a SOCKS5 proxy
netscope scan --socks 127.0.0.1:1080 10.0.0.0/8
```

---

## Subcommands

```text
netscope gui    [target]           # DemiGlass GUI (Windows, Linux, macOS)
netscope scan   [flags] <target>   # Plain-text, JSON or CSV scan — all platforms
netscope tui    [target]   # Terminal UI — all platforms
netscope sensor serve|attach|pair|clients|fingerprint   # Sensor daemon (see Sensors below)
netscope status [--socket PATH]    # Version, uptime and host count of a running sensor
netscope help [command]            # Help; every command also takes --help
netscope service <addr> <token>    # Internal: sensor service subprocess (spawned by GUI)
```

Bare `netscope` opens the GUI on Windows and in a graphical session on Linux and macOS; over SSH or
with no display it prints the help. A target needs `scan`: `netscope scan 192.0.2.0/24`.

## Sensors

A **sensor** does all the network work; the GUI only displays. The GUI starts one on your own
machine. To scan another LAN from your desktop, run a sensor there (a server, a firewall) and add it in the GUI.

```text
netscope sensor serve                      # on the remote host: start the daemon
netscope sensor pair --host 192.0.2.10     # prints a one-time netscope://… string (valid 10 minutes)
netscope sensor fingerprint                # prints the sensor's fingerprint to compare
netscope sensor clients [revoke NAME|PIN]  # list or revoke paired GUIs
```

- **Mutual TLS:** set `listen = "192.0.2.10:8443"` in the sensor's `config.toml`, run `sensor pair`,
  then in the GUI choose Tools > Sensor > add and paste the string. Leave the fingerprint empty to be asked to confirm it.
- **SSH:** add a sensor with an `ssh` destination; the GUI runs `ssh host netscope sensor attach`, so no port is opened.
- **Windows service:** `netscope sensor install` (as Administrator). Linux and BSD unit files are in `packaging/`.
- The sensor can keep a host and change-event database (`--database`, off by default).

Details, config keys and the safety model: [Remote Sensors](https://github.com/DemiCloud/netscope/wiki/Remote-Sensors).

Bare `netscope` (no subcommand) picks the platform default:

| Platform | Default |
| ---------- | --------- |
| Windows | `gui` |
| Linux, macOS | `gui` in a graphical session (not over SSH); otherwise `tui` |
| FreeBSD / BSD | `tui` |

Override with `default_mode = "gui"`, `"tui"` or `"scan"` in `config.toml`.

---

## CLI Flags

```text
netscope scan [flags] <target>
```

`target` is a single IPv4 address (`10.0.0.1`) or CIDR range (`192.168.1.0/24`).
Non-private targets prompt for confirmation.

| Flag | Short | Default | Description |
| ------ | ------- | --------- | ------------- |
| `--timeout` | `-t` | `1s` | Per-host probe timeout (50 ms – 5 m) |
| `--concurrency` | `-c` | `256` | Max concurrent probes (1 – 65535) |
| `--format` | `-f` | `text` | Output format: `text`, `json`, `csv` |
| `--output` | `-o` | *(stdout)* | Write output to file |
| `--ports` | `-p` | *(config)* | Comma-separated TCP ports to scan |
| `--interface` | `-i` | *(auto)* | NIC for ARP (e.g. `eth0`) |
| `--snmp-community` | | `public` | SNMP v2c community string |
| `--socks` | | | SOCKS5 proxy `host:port` |
| `--no-ping` | | | Scan all IPs without ICMP pre-check |
| `--no-snmp` | | | Disable SNMP probing |
| `--no-broadcast` | | | Disable mDNS / SSDP discovery |
| `--no-banner` | | | Disable service banner grabbing |
| `--no-netbios` | | | Disable NetBIOS name queries |
| `--show-down` | | | Include non-responding hosts in output |
| `--version` | `-V` | | Print version and exit |

---

## Configuration

Config file is loaded from (in order of precedence):

1. Platform user config directory:
   - **Windows:** `%APPDATA%\demicloud\netscope\config.toml`
   - **Linux / BSD:** `~/.config/demicloud/netscope/config.toml`
2. `./config.toml` (current working directory — useful for per-project CLI overrides)

If no file exists, built-in defaults are used silently. The file is **not** created
automatically — the GUI prompts on first save.

### All Options

```toml
# Platform default when no subcommand is given.
# Values: "scan", "tui", "gui", or "" (platform auto-select)
default_mode = ""

[scan]
timeout          = "1s"     # Per-host probe timeout (Go duration string)
concurrency      = 256      # Max concurrent probes
ports            = [21, 22, 23, 25, 80, 443, 445, 3389, 8080, 8443]
ping_first       = true     # ICMP liveness check before TCP port scan
broadcast_listen = "3s"     # mDNS + SSDP listen window; "0s" disables
snmp_community   = "public" # SNMP v2c community string; "" disables SNMP
interface        = ""       # NIC for ARP; "" = auto-detect
banner_grab      = true     # Grab SSH / HTTP / FTP / SMTP / Telnet banners
netbios          = true     # NetBIOS name queries (UDP 137)
socks_proxy      = ""       # SOCKS5 proxy "host:port"
default_target   = ""       # Pre-fill GUI target box on startup

# Custom protocol handlers — %s is replaced with the host IP
[scan.protocol_handlers]
# http   = "firefox http://%s"
# https  = "firefox https://%s"
# ssh    = "putty.exe -ssh %s"
# rdp    = "mstsc.exe /v:%s"
# ftp    = ""
# telnet = ""
# smb    = ""
```

---

## Output Formats

### `text` (default)

Fixed-width, ANSI-coloured when writing to a TTY:

```text
IP               Hostname / NetBIOS             MAC                Vendor               Latency   OS            Ports         Banners / SNMP
192.168.1.1      router.local                   aa:bb:cc:dd:ee:ff  Cisco Systems         2ms       RouterOS      22,80,443     SSH: ROSSSH  HTTP: Apache/2.4
  └ [mdns] My Printer (_ipp._tcp)
```

Progress is printed to stderr: `[45%]  45/100 probed  12 alive`

Pass `--show-down` to show non-responding hosts (greyed out).

### `json`

Pretty-printed JSON array. Example object:

```json
{
  "ip": "192.168.1.1",
  "alive": true,
  "mac": "aa:bb:cc:dd:ee:ff",
  "vendor": "Cisco Systems",
  "hostname": "router.local",
  "os": "RouterOS",
  "open_ports": [22, 80, 443],
  "latency_ms": 2,
  "ttl": 64,
  "banner": { "ssh": "ROSSSH", "http": "Apache/2.4" },
  "snmp": { "sys_name": "router", "sys_descr": "Linux 5.15" },
  "services": [{ "source": "mdns", "name": "My Printer", "type": "_ipp._tcp", "details": "..." }]
}
```

### `csv`

RFC 4180 CSV with a header row. Columns:

```text
ip, alive, mac, vendor, hostname, netbios, os, open_ports, latency_ms, ttl,
banner_ssh, banner_http, banner_https, banner_ftp, banner_smtp, banner_telnet,
snmp_descr, snmp_name, snmp_location, snmp_contact, services
```

`open_ports` is semicolon-separated. `services` entries are `[source] name (type)` joined by `"; "`.

---

## Fingerprinting

Elevation improves fingerprinting; it never decides whether discovery works. Without it, hosts are still found (ARP is skipped, ICMP falls back to unprivileged UDP, and TCP liveness on the configured ports is the final fallback).

**Without elevation**

- TCP connect banners (HTTP, HTTPS/TLS certificate, SSH, Telnet, FTP) and open-port inference (printer, camera, Cast, iOS ports)
- SNMP sysDescr, mDNS, SSDP and NetBIOS self-announcements
- MAC vendor (OUI) lookup, when the MAC is in the OS ARP cache
- TCP stack hints from the kernel (Linux `TCP_INFO`)

**Additionally with an elevated sensor**

- ARP batch scan, which yields MACs and so vendor data for every host on the segment
- Raw ICMP ping with a real TTL
- Raw SYN stack fingerprint (window size, TTL, IP ID, ISN)
- Passive capture: DHCP, LLDP/CDP and NDP

**How evidence is combined**

- Device identity (class, manufacturer, model) keeps, per field, the single strongest candidate. A `Confirmed` value (the device announced it: SNMP, mDNS, SSDP, a banner) always outranks an `Inferred` one (deduced from ports, OS guess or OUI).
- OS guesses are scored separately: each signal votes for an OS with the weight in the table below, votes add up, a guess needs a minimum total, and agreeing signals earn a small corroboration bonus.
- The OS guess feeds back into the device class as an `Inferred` value.

---

## OS Detection

OS guesses are produced by a confidence-weighted voting system:

| Source | Weight | Examples |
| ------ | ------ | --------- |
| SNMP sysDescr | 90 | Self-reported OS string |
| Proprietary SSH banner | 90 | `SSH-2.0-ROSSSH` → RouterOS |
| Specific SSH banner | 85 | Mentions distro or vendor |
| HTTP vendor header | 75 | `Microsoft-IIS`, `HTTPAPI` |
| MAC OUI (single-OS vendor) | 75 | MikroTik → RouterOS, Cisco → Cisco IOS |
| MAC OUI (multi-OS vendor) | 40 | Apple → macOS |
| mDNS / SSDP service type | 65 | `_airplay._tcp` → macOS |
| TCP SYN window size | 55 | OS-specific initial window |
| Generic HTTP banner | 50 | Apache / nginx (can run anywhere) |
| Generic SSH presence | 40 | SSH open, no other signal → Linux |
| ICMP TTL heuristic | 30 | TTL ≈ 128 → Windows, ≈ 64 → Linux |

Possible reported values: `Windows`, `Linux`, `macOS`, `Network Device`, `RouterOS`,
`Cisco IOS`, `JunOS`, `Ubiquiti`, `Aruba`, `Fortinet`.

---

## Elevation & Raw Sockets

Elevation adds detail (see Fingerprinting); host discovery works without it. These features need it:

| Feature | Linux | Windows |
| --------- | ------- | --------- |
| ARP batch scan | CAP_NET_RAW | Standard user |
| ICMP liveness | CAP_NET_RAW | Standard user |
| TCP SYN probe | CAP_NET_RAW | Standard user |
| DHCP passive capture | Not available | Elevated service (UAC prompt) |

On Linux, grant the binary the necessary capability instead of running as root:

```bash
sudo setcap cap_net_raw+ep ./netscope
```

On Windows, the GUI can relaunch its sensor with UAC elevation (File → Elevate Sensor) to unlock
DHCP capture. The main GUI window itself does not need elevation.

---

## SOCKS5 Proxy Mode

```bash
netscope scan --socks 127.0.0.1:1080 10.10.0.0/16
```

When a proxy is configured all TCP connections (port scans and banner grabs) are routed
through it. Protocols that cannot be proxied — ARP, ICMP, mDNS, SSDP, WS-Discovery,
NetBIOS UDP, SNMP UDP — are automatically disabled.

---

## Platform Support

| Feature | Windows | Linux | macOS | FreeBSD |
| --------- | --------- | ------- | ------- | --------- |
| CLI | ✓ | ✓ | ✓ | ✓ |
| TUI | ✓ | ✓ | ✓ | ✓ |
| GUI | ✓ | ✓ (X11, Wayland) | ✓ (Cocoa) | untested |
| DHCP capture | ✓ (elevated) | ✓ (elevated) | — | — |
| LLDP / CDP / NDP capture | ✓ (elevated, optional Npcap) | ✓ (elevated) | — | — |
| ARP scan | ✓ | ✓ | ✓ | ✓ |
| TCP SYN probe | ✓ | ✓ (CAP_NET_RAW) | ✓ | ✓ (CAP_NET_RAW) |
| mDNS / SSDP / WSD | ✓ | ✓ | ✓ | ✓ |

---

## Building from Source

**Requirements:**

- Go 1.25+
- Linux / WSL for cross-compilation

```bash
# Clone
git clone https://github.com/demicloud/netscope.git
cd netscope

# Development builds
make linux           # Static Linux binary (CLI + TUI + GUI)
make darwin          # macOS arm64 + amd64 (cross-compiled from Linux)
make windows         # Windows binary (cross-compiled from Linux)
make bsd             # FreeBSD binary

# All static platforms at once
make all

# Stripped release builds → dist/
make release

# Tests and vet
make test
make vet
```

Build tags used internally:

| Tag | Effect |
| --- | ------ |
| `with_oui` | Embeds `oui.json` for MAC vendor lookup (applied by all Makefile targets) |

Version is injected at link time from `git describe`:

```bash
-ldflags "-X main.version=$(git describe --tags --always --dirty)"
```

---

## Architecture

```text
cmd/netscope/       Unified entry point; dispatches to CLI, TUI, or GUI
cmd/gui-dg/          DemiGlass GUI (Windows, Linux, macOS; no CGo)
internal/scan/       All network I/O, scanning, enrichment, result types, wire protocol
internal/config/     TOML config; Load() / SaveTo()
```

**Key design rules:**

- All network I/O goes through `internal/scan/`. The GUI never calls scan functions or
  opens sockets directly.
- The GUI spawns itself as a `service` subprocess. The parent generates an ephemeral
  ECDSA P-256 TLS certificate and passes its SHA-256 fingerprint on the command line.
  Communication is newline-delimited JSON over a TLS 1.3 loopback connection.
- The service IPC client (`cmd/gui-dg/service.go`) has zero GUI imports — it can be
  reused by any front-end.
- No CGo on Windows, Linux static, or FreeBSD. Win32 accessed entirely via
  `syscall.NewLazyDLL`.

---

## License

See [LICENSE](https://github.com/demicloud/netscope/blob/main/LICENSE).
