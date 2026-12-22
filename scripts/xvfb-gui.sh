#!/usr/bin/env bash
# Runs a command against a private Xvfb display, never WSLg or the desktop.
# /tmp/.X11-unix may belong to WSLg, so a private mount namespace gets its own.
#
#   scripts/xvfb-gui.sh CMD [ARGS...]   (DISPLAY is set to the Xvfb display)
set -euo pipefail

if [ -z "${XVFB_NS:-}" ]; then
	command -v Xvfb >/dev/null || { echo "Xvfb not installed" >&2; exit 127; }
	exec env XVFB_NS=1 unshare -rm "$0" "$@"
fi

mount -t tmpfs tmpfs /tmp/.X11-unix
chmod 1777 /tmp/.X11-unix
disp=${NS_XVFB_DISPLAY:-:99}
Xvfb "$disp" -screen 0 1280x800x24 -nolisten tcp >/dev/null 2>&1 &
xpid=$!
trap 'kill "$xpid" 2>/dev/null' EXIT
for _ in $(seq 50); do [ -S "/tmp/.X11-unix/X${disp#:}" ] && break; sleep 0.1; done
unset WAYLAND_DISPLAY
export DISPLAY=$disp DEMIGLASS_BACKEND=x11
"$@"
