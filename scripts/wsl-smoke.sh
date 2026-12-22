#!/usr/bin/env bash
# WSL smoke tests: CLI, TUI (pty), GUI (terminal backend; Xvfb if present), sensor
# round-trip and the Windows exe via interop. Checks that need tools or a
# display that are missing print SKIP; nothing is installed.
#
#   scripts/wsl-smoke.sh              build (make linux) and run everything
#   NS_BIN=path NS_WIN_EXE=path scripts/wsl-smoke.sh
#
# Exit status is 1 if any check FAILs; SKIPs do not fail the run.
set -u

root=$(cd "$(dirname "$0")/.." && pwd)
BIN=${NS_BIN:-$root/build/net-scope_linux_amd64}
WIN_EXE=${NS_WIN_EXE:-/mnt/d/Tools/NetScope/NetScope.exe}
tmp=$(mktemp -d)
pids=()
pass=0 fail=0 skip=0

cleanup() {
	for p in "${pids[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null; done
	rm -rf "$tmp"
}
trap cleanup EXIT

ok()   { echo "PASS  $1"; pass=$((pass + 1)); }
bad()  { echo "FAIL  $1${2:+: $2}"; fail=$((fail + 1)); }
skip() { echo "SKIP  $1${2:+: $2}"; skip=$((skip + 1)); }

# waitexit PID SECONDS: returns 0 once PID has exited, 1 on timeout.
waitexit() {
	local i
	for ((i = 0; i < $2 * 10; i++)); do
		kill -0 "$1" 2>/dev/null || return 0
		sleep 0.1
	done
	return 1
}

if [ "${NS_NO_BUILD:-}" != 1 ] && [ -z "${NS_BIN:-}" ]; then
	(cd "$root" && make linux >"$tmp/build.log" 2>&1) || { cat "$tmp/build.log"; echo "FAIL  make linux"; exit 1; }
fi
[ -x "$BIN" ] || { echo "FAIL  $BIN not found"; exit 1; }

# --- version ---
v=$("$BIN" --version 2>&1)
case $v in net-scope*) ok "linux --version ($v)" ;; *) bad "linux --version" "$v" ;; esac

# --- CLI against loopback ---
out=$(timeout 30 "$BIN" cli --no-broadcast --no-snmp --no-banner 127.0.0.1 2>&1)
if echo "$out" | grep -q '127\.0\.0\.1' && echo "$out" | grep -qi 'alive'; then
	ok "cli 127.0.0.1"
else
	bad "cli 127.0.0.1" "$(echo "$out" | head -3)"
fi

# --- pty checks: TUI quits on q; DemiGlass terminal backend (no window) ---
# DEMIGLASS_BACKEND=tui draws the GUI in the terminal, so the GUI is smoke
# tested without ever opening a window or touching the desktop's focus.
pty_check() { # mode (tui|gui)
	python3 -I - "${2:-$BIN}" "$1" <<'PY'
import os, pty, select, signal, sys, time
exe, mode = sys.argv[1], sys.argv[2]
pid, fd = pty.fork()
if pid == 0:
    os.environ["TERM"] = "xterm-256color"
    if mode == "gui":
        os.environ["DEMIGLASS_BACKEND"] = "tui"
        os.environ.pop("DISPLAY", None)
        os.environ.pop("WAYLAND_DISPLAY", None)
        os.execv(exe, [exe, "gui", "127.0.0.1"])
    os.execv(exe, [exe, "tui", "127.0.0.1"])
import fcntl, struct, termios
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 140, 0, 0))
buf = b""
def drain(t):
    # Plays the terminal: the UI asks for the background colour (OSC 11) and
    # the cursor position (DSR) and may block until they are answered.
    global buf
    end = time.time() + t
    while time.time() < end:
        r, _, _ = select.select([fd], [], [], 0.1)
        if r:
            try:
                d = os.read(fd, 65536)
            except OSError:
                return
            if not d:
                return
            buf += d
            if b"\x1b]11;?" in d:
                os.write(fd, b"\x1b]11;rgb:0000/0000/0000\x1b\\")
            if b"\x1b[6n" in d:
                os.write(fd, b"\x1b[1;1R")
def reaped():
    try:
        p, st = os.waitpid(pid, os.WNOHANG)
    except ChildProcessError:
        return True, 0
    return (p != 0), (os.waitstatus_to_exitcode(st) if p else 0)
drain(3)
done, rc = reaped()
if done:
    print("FAIL exited early (rc %d): %r" % (rc, buf[-300:])); sys.exit()
if not buf:
    os.kill(pid, 9); print("FAIL no output"); sys.exit()
if mode == "tui":
    os.write(fd, b"q")
else:
    os.kill(pid, signal.SIGTERM)
end = time.time() + 6
while time.time() < end:
    drain(0.2)
    done, rc = reaped()
    if done:
        if b"panic" in buf or b"fatal error" in buf:
            print("FAIL panic in output"); sys.exit()
        print("PASS %d bytes, %s rc=%d" % (len(buf), "quit on q" if mode == "tui" else "SIGTERM", rc)); sys.exit()
os.kill(pid, 9)
print("FAIL did not exit")
PY
}
for mode in tui gui; do
	name="tui pty"; [ "$mode" = gui ] && name="gui (DemiGlass terminal backend, no window)"
	if command -v python3 >/dev/null; then
		exe=$BIN
		if [ "$mode" = gui ]; then
			exe=$tmp/net-scope-tuibackend
			if ! (cd "$root" && CGO_ENABLED=0 go build -tags tui -o "$exe" ./cmd/net-scope) 2>"$tmp/tui-build.log"; then
				bad "$name" "build -tags tui failed: $(head -c 200 "$tmp/tui-build.log")"; continue
			fi
		fi
		res=$(pty_check "$mode" "$exe")
		case $res in PASS*) ok "$name: ${res#PASS }" ;; *) bad "$name" "$res" ;; esac
	else
		skip "$name" "python3 not installed"
	fi
done

# Windowed GUI checks only on a private Xvfb display (scripts/xvfb-gui.sh), never on the desktop.
if command -v Xvfb >/dev/null && command -v unshare >/dev/null; then
	inner='"$1" gui 127.0.0.1 >"$2" 2>&1 & g=$!; sleep 4
	alive1=0; kill -0 $g 2>/dev/null && alive1=1
	if command -v xdotool >/dev/null; then
		xdotool mousemove 205 63 click 1; sleep 1; xdotool mousemove 233 95 click 1; sleep 1; xdotool key Escape; sleep .5
		xdotool mousemove 581 98 click 1; sleep 3
	fi
	alive2=0; kill -0 $g 2>/dev/null && alive2=1
	kill -TERM $g; wait $g; echo "alive=$alive1$alive2"'
	res=$(timeout 60 "$root/scripts/xvfb-gui.sh" bash -c "$inner" _ "$BIN" "$tmp/gui-x11.log" 2>&1 | tail -1)
	if [ "$res" = "alive=11" ] && ! grep -qE 'panic:|fatal error' "$tmp/gui-x11.log"; then
		ok "gui x11 on private Xvfb (menus/Hosts dialog/scan clicked via xdotool, no panic)"
	else
		bad "gui x11 on private Xvfb" "${res:-no output}: $(head -c 300 "$tmp/gui-x11.log")"
	fi
else
	skip "gui x11 window" "Xvfb or unshare not installed; WSLg is never used (it steals focus)"
fi
if command -v weston >/dev/null; then
	xdg=$tmp/xdg; mkdir -p "$xdg"; chmod 700 "$xdg"
	XDG_RUNTIME_DIR=$xdg weston --backend=headless --socket=ns-wl --idle-time=0 >"$tmp/weston.log" 2>&1 &
	wpid=$!; pids+=("$wpid"); sleep 3
	env -u DISPLAY XDG_RUNTIME_DIR=$xdg WAYLAND_DISPLAY=ns-wl DEMIGLASS_BACKEND=wayland "$BIN" gui 127.0.0.1 >"$tmp/gui-wl.log" 2>&1 &
	gpid=$!; pids+=("$gpid"); sleep 4
	if ! kill -0 "$gpid" 2>/dev/null; then
		bad "gui wayland on headless weston" "exited early: $(head -c 300 "$tmp/gui-wl.log")"
	else
		kill -TERM "$gpid"
		if waitexit "$gpid" 5 && ! grep -qE 'panic:|fatal error' "$tmp/gui-wl.log"; then
			ok "gui wayland on headless weston (alive 4s, exits on SIGTERM)"
		else
			bad "gui wayland on headless weston" "no clean exit or panic"
		fi
	fi
	kill "$wpid" 2>/dev/null
else
	skip "gui wayland" "weston not installed"
fi
if command -v tmux >/dev/null; then
	skip "tui under tmux" "covered by the pty check"
else
	skip "tui under tmux" "tmux not installed"
fi

# --- sensor round-trip over a unix socket ---
sock=$tmp/s.sock
"$BIN" sensor serve --socket "$sock" >"$tmp/serve.log" 2>&1 &
spid=$!; pids+=("$spid")
for _ in $(seq 50); do [ -S "$sock" ] && break; sleep 0.1; done
if [ ! -S "$sock" ]; then
	bad "sensor serve" "no socket: $(head -c 200 "$tmp/serve.log")"
else
	att=$( (echo '{"cmd":"if-snapshot"}'; sleep 2) | timeout 8 "$BIN" sensor attach --socket "$sock" 2>&1)
	if echo "$att" | head -1 | grep -q '^NETSCOPE-ATTACH/1' && echo "$att" | grep -q '"ready":true' &&
		echo "$att" | grep -q 'if_snap'; then
		ok "sensor serve + attach (handshake, if-snapshot)"
	else
		bad "sensor serve + attach" "$(echo "$att" | head -c 300)"
	fi
fi
kill "$spid" 2>/dev/null
if waitexit "$spid" 5; then ok "sensor serve exits on SIGTERM"; else bad "sensor serve exits on SIGTERM"; fi

# --- Windows exe through WSL interop ---
# The release build is a GUI-subsystem exe: it has no console, so --version
# prints nothing; `cli -o FILE` is the reliable check.
if [ ! -x "$WIN_EXE" ]; then
	skip "windows exe" "$WIN_EXE not found"
elif ! command -v wslpath >/dev/null; then
	skip "windows exe" "not running under WSL"
else
	wout=$tmp/win.txt
	timeout 60 "$WIN_EXE" cli -o "$(wslpath -w "$wout")" --no-broadcast --no-snmp --no-banner 127.0.0.1 >/dev/null 2>&1
	if [ -s "$wout" ] && grep -q '127\.0\.0\.1' "$wout"; then
		ok "windows exe cli 127.0.0.1"
	else
		bad "windows exe cli 127.0.0.1" "no output file"
	fi
fi

echo
echo "smoke: $pass passed, $fail failed, $skip skipped"
[ "$fail" -eq 0 ]
