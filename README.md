# NetScope

[![check](https://github.com/DemiCloud/netscope/actions/workflows/check.yml/badge.svg?branch=main)](https://github.com/DemiCloud/netscope/actions/workflows/check.yml)
[![release](https://img.shields.io/github/v/release/DemiCloud/netscope)](https://github.com/DemiCloud/netscope/releases/latest)
[![license](https://img.shields.io/github/license/DemiCloud/netscope)](LICENSE)

A lightweight network discovery and visibility platform for LAN environments. NetScope combines
active probing, passive listening, device fingerprinting and change detection in a single
binary, with a graphical, terminal or command-line front-end.

| GUI | TUI |
| --- | --- |
| ![Status](docs/img/gui-status.png) | ![Status](docs/img/tui-status.png) |

## Features

- **Discovery:** ARP, ICMP and TCP liveness checks find hosts; mDNS, SSDP, WS-Discovery, NetBIOS and SNMP add names and details.
- **Fingerprinting:** banners, certificates, open ports, MAC vendor and TCP stack behaviour are combined into a device class and OS guess.
- **Passive listening:** DHCP, LLDP/CDP and NDP traffic is captured with an elevated sensor.
- **DHCP testing:** an elevated sensor can ask which DHCP servers answer, without taking a lease.
- **Change history:** new and vanished devices, IP/MAC changes and service changes are logged.
- **Sensors:** the GUI only displays; a local, SSH or mutual-TLS sensor does the network work, so you can inspect a remote LAN from your desktop.
- **Output:** live Status, Hosts, Timeline and Topology views, plus JSON, CSV and text export.

## Screenshots

| | |
| --- | --- |
| ![Every host seen, with vendor, class and history](docs/img/gui-hostdb.png)<br>*Every host seen, with vendor, class and history* | ![Topology, with an LLDP-discovered switch](docs/img/gui-topology.png)<br>*Topology, with an LLDP-discovered switch* |
| ![Services across the network](docs/img/gui-services.png)<br>*Services across the network* | ![Timeline of what changed and when](docs/img/gui-timeline.png)<br>*Timeline of what changed and when* |
| ![DHCP exchanges, one row each](docs/img/gui-dhcp.png)<br>*DHCP exchanges, one row each* | ![Test DHCP: who answers a new client, rogue servers included](docs/img/gui-dhcptest.png)<br>*Test DHCP: who answers a new client, rogue servers included* |

![Security Check](docs/img/gui-security.png)<br>*Security Check of the sensor's own settings*

### In a terminal

| | |
| --- | --- |
| ![Hosts](docs/img/tui-hostdb.png)<br>*Hosts* | ![Topology](docs/img/tui-topology.png)<br>*Topology* |
| ![Services](docs/img/tui-services.png)<br>*Services* | ![Timeline](docs/img/tui-timeline.png)<br>*Timeline* |

## Install

Download a binary from the [latest release](https://github.com/DemiCloud/netscope/releases/latest)
(Linux x86-64 and ARM64, macOS Intel and Apple silicon, Windows x86-64, FreeBSD x86-64). Each release includes SHA-256
checksums and a CycloneDX SBOM per binary.

To build from source you need Go 1.26 or newer:

```bash
git clone https://github.com/DemiCloud/netscope.git
cd netscope
make linux     # also: make darwin, windows, bsd; binaries land in build/
```

## Usage

```bash
netscope                          # open the GUI (or the terminal UI without a display)
netscope tui 192.0.2.0/24         # the GUI drawn in the terminal
netscope scan 192.0.2.0/24        # one-shot scan: text to the terminal
netscope scan -f json -o out.json 192.0.2.0/24
netscope help [command]           # every command also takes --help
```

| Command | Purpose |
| --- | --- |
| `gui [target]` | Graphical interface (Windows, Linux, macOS) |
| `tui [target]` | Terminal interface, all platforms |
| `scan <target>` | Plain-text, JSON or CSV scan |
| `sensor serve\|attach\|pair\|clients\|fingerprint` | Long-lived sensor daemon for remote use |
| `status` | Status of a running sensor |

A target is an IPv4 address or CIDR range. Without a subcommand, Windows and graphical sessions
open the GUI and everything else opens the TUI; set `default_mode` in `config.toml` to override.
Flags, configuration keys and output formats are in the [wiki](https://github.com/DemiCloud/netscope/wiki).

## Elevation and fingerprinting

Host discovery works without elevated privileges. Elevation improves fingerprinting; it is never
required to find hosts.

| | Without elevation | With an elevated sensor |
| --- | --- | --- |
| Liveness | TCP connect, unprivileged ICMP | ARP scan, raw ICMP with real TTL |
| Identity | Banners, TLS certificates, port inference, SNMP, mDNS, SSDP, NetBIOS | Plus passive DHCP, LLDP/CDP and NDP |
| MAC vendor | Hosts already in the OS ARP cache | Every host on the segment |
| TCP stack | Kernel hints (Linux) | Raw SYN fingerprint |

Evidence is combined in two steps. For each device property (class, manufacturer, model) the
strongest single piece of evidence wins, and anything the device announces itself (SNMP, mDNS,
SSDP, banners) outranks what is merely deduced. The OS guess is scored separately: each signal
votes with a weight, agreeing signals add a bonus, and the result feeds back into the device
class. See [Features](https://github.com/DemiCloud/netscope/wiki/Features) for the signal weights.

On Linux, grant raw-socket access without running as root with
`sudo setcap cap_net_raw+ep ./netscope`. On Windows the GUI can relaunch its sensor with UAC
(File > Elevate Sensor); the GUI itself never needs elevation.

## Remote sensors

In the GUI, `Tools > Sensor > Add Sensor...` shows this computer's fingerprint. Add it to the
config on the remote host:

```toml
[[authorized_clients]]
name = "alice-laptop"
fingerprint = "<fingerprint>"
```

Run `netscope sensor serve --config <file>` there; it prints its address and fingerprint. Enter
both in the dialog. Or connect over SSH with no open port. Details and the security model: [Remote Sensors](https://github.com/DemiCloud/netscope/wiki/Remote-Sensors).

## Platform support

| | Windows | Linux | macOS | FreeBSD |
| --- | --- | --- | --- | --- |
| CLI and TUI | ✓ | ✓ | ✓ | ✓ |
| GUI | ✓ | ✓ (X11, Wayland) | ✓ | untested |
| Passive capture (DHCP, LLDP/CDP, NDP) | ✓ (elevated) | ✓ (elevated) | — | — |
| ARP scan | ✓ | ✓ | ✓ | ✓ |

## Documentation

- [Wiki](https://github.com/DemiCloud/netscope/wiki): features, CLI reference, configuration, FAQ
- [Architecture](https://github.com/DemiCloud/netscope/wiki/Architecture)
- [Contributing and layout](AGENTS.md), [source layout](docs/dev/layout.md)

Screenshots are generated from made-up demo data with `make screenshots`.

## License

[MIT](LICENSE)
