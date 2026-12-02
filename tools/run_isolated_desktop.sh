#!/bin/sh
# Native X11/D-Bus validation without owner services, data, cache or clipboard.
set -eu
if [ "$#" -eq 0 ]; then
  echo "usage: $0 COMMAND [ARGUMENT ...]" >&2
  exit 2
fi
run_dir=$(mktemp -d /tmp/mkp-display.XXXXXX)
trap 'rm -rf "$run_dir"' EXIT
mkdir -m 700 "$run_dir/runtime" "$run_dir/data" "$run_dir/config" "$run_dir/cache"
# Deliberately omit servicedir/standard_session_servicedirs. A private bus with
# system activation directories still launches portals, permission stores and
# document FUSE mounts; a new bus address alone does not isolate those services.
cat > "$run_dir/bus.conf" <<'BUS'
<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>session</type>
  <listen>unix:tmpdir=/tmp</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow send_destination="*"/>
    <allow receive_sender="*"/>
    <allow own="*"/>
  </policy>
</busconfig>
BUS
env -u WAYLAND_DISPLAY XDG_RUNTIME_DIR="$run_dir/runtime" \
  XDG_DATA_HOME="$run_dir/data" XDG_DATA_DIRS="$run_dir/data" \
  XDG_CONFIG_HOME="$run_dir/config" XDG_CACHE_HOME="$run_dir/cache" \
  dbus-run-session --config-file="$run_dir/bus.conf" -- \
  xvfb-run --auto-servernum "$@"
