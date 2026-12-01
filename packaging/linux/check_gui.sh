#!/bin/sh
# Verify the X11 window exported by an isolated MyKeePass instance.
set -eu

if [ "$#" -ne 1 ]; then
  echo "usage: $0 MYKEEPASS_BINARY" >&2
  exit 2
fi

binary=$(realpath "$1")
run_dir=$(mktemp -d /tmp/mykeepass-gui.XXXXXX)
trap 'rm -rf "$run_dir"' EXIT

mkdir -m 700 "$run_dir/runtime"
# Keep host-registered D-Bus services (including desktop portals) out of the smoke test.
if env -u WAYLAND_DISPLAY XDG_RUNTIME_DIR="$run_dir/runtime" \
  XDG_DATA_HOME="$run_dir" XDG_DATA_DIRS="$run_dir" \
  dbus-run-session -- xvfb-run --auto-servernum \
  sh -eu -s -- "$binary" "$run_dir" >"$run_dir/session.log" 2>&1 <<'SESSION'
  "$1" --data-dir "$2/data" >"$2/app.log" 2>&1 &
  app_pid=$!
  trap 'kill "$app_pid" 2>/dev/null || true; wait "$app_pid" 2>/dev/null || true' EXIT

  attempts=0
  while [ "$attempts" -lt 100 ] && kill -0 "$app_pid" 2>/dev/null; do
    if properties=$(xprop -name "MyKeePass — Locked" WM_CLASS _NET_WM_ICON 2>/dev/null) &&
      printf "%s\n" "$properties" | grep -Eq "^WM_CLASS.*= \"dev\.fanchao\.MyKeePass\", \"dev\.fanchao\.MyKeePass\"$" &&
      printf "%s\n" "$properties" | grep -Eq "^_NET_WM_ICON\(CARDINAL\) = .*Icon \([1-9][0-9]* x [1-9][0-9]*\):"; then
      exit 0
    fi
    attempts=$((attempts + 1))
    sleep 0.1
  done

  printf "%s\n" "${properties:-MyKeePass window not found}" >&2
  cat "$2/app.log" >&2
  exit 1
SESSION
then
  echo "MyKeePass X11 window class and icon verified"
else
  cat "$run_dir/session.log" >&2
  exit 1
fi
