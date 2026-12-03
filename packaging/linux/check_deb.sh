#!/bin/sh
# Install a .deb on a clean Debian or Ubuntu container and verify its files
# and binaries. Only the package's Depends are installed, not its Recommends.
#
#   check_deb.sh PACKAGE
#
# Needs root (apt). Meant for a throwaway container, as the Build workflow
# runs it.
set -eu

if [ $# -ne 1 ]; then
  echo "usage: $0 PACKAGE" >&2
  exit 2
fi
package=$(realpath "$1")

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends "$package" \
  desktop-file-utils dbus-x11 xauth x11-utils xvfb >/dev/null

test -x /usr/bin/mykeepass
test -x /usr/bin/mykeepass-proxy
# Debian 12's validator predates SingleMainWindow (Desktop Entry 1.5).
problems=$(desktop-file-validate /usr/share/applications/dev.fanchao.MyKeePass.desktop |
  grep -v '"SingleMainWindow"' || true)
if [ -n "$problems" ]; then
  echo "$problems" >&2
  exit 1
fi
test -f /usr/share/icons/hicolor/256x256/apps/dev.fanchao.MyKeePass.png
test -s /usr/share/doc/mykeepass/THIRD_PARTY_LICENSES.html
test -s /usr/share/doc/mykeepass/copyright
mykeepass --version
mykeepass-proxy --version
"$(dirname "$0")/check_gui.sh" /usr/bin/mykeepass
apt-get remove -y -qq mykeepass >/dev/null
test ! -e /usr/bin/mykeepass
test ! -e /usr/bin/mykeepass-proxy

echo "check_deb.sh: $package installs, passes smoke checks, and uninstalls"
