#!/bin/sh
# Pack the release binaries into a .deb.
#
#   build_deb.sh APP PROXY LICENSES VERSION OUT_DIR
#
# APP is cargo's mykeepass binary, installed as /usr/bin/mykeepass;
# PROXY is cargo's mykeepass-proxy Native Messaging binary, installed as
# /usr/bin/mykeepass-proxy. LICENSES is the THIRD_PARTY_LICENSES.html
# cargo-about wrote (about.toml), installed in /usr/share/doc/mykeepass next
# to MyKeePass's own LICENSE as the copyright file.
#
# Runs on Debian or Ubuntu: it needs dpkg-deb and dpkg-shlibdeps. Build on
# the oldest release you want to support, since the glibc it links against
# is the oldest one the package will install on.
set -eu

if [ $# -ne 5 ]; then
  echo "usage: $0 APP PROXY LICENSES VERSION OUT_DIR" >&2
  exit 2
fi
app=$1
proxy=$2
licenses=$3
version=$4
out_dir=$5

app_id=dev.fanchao.MyKeePass
packaging=$(cd "$(dirname "$0")" && pwd)
assets=$packaging/../../assets
arch=$(dpkg --print-architecture)

# The Native Messaging proxy must stay lightweight and never link Slint.
if LC_ALL=C grep -aq i_slint_backend_winit "$proxy"; then
  echo "build_deb.sh: $proxy has the UI in it; build it with cargo build -p mykeepass-proxy alone" >&2
  exit 1
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
root=$work/root

mkdir -p "$root/usr/bin" "$root/usr/share/applications" \
  "$root/usr/share/icons" "$root/usr/share/doc/mykeepass" "$root/DEBIAN"
install -m 755 -s "$app" "$root/usr/bin/mykeepass"
install -m 755 -s "$proxy" "$root/usr/bin/mykeepass-proxy"
install -m 644 "$packaging/$app_id.desktop" "$root/usr/share/applications/"
cp -R "$assets/linux/hicolor" "$root/usr/share/icons/"
install -m 644 "$licenses" "$root/usr/share/doc/mykeepass/THIRD_PARTY_LICENSES.html"
# Debian's machine-readable format, with LICENSE's text (after its title
# line) as the license: indented, blank lines as " .".
{
  printf 'Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\n'
  printf 'Upstream-Name: mykeepass\nSource: https://github.com/cloudwalkerlabs/mykeepass\n\n'
  printf 'Files: *\n'
  printf 'Copyright: %s\n' "$(sed -n 's/^Copyright (c) //p' "$packaging/../../LICENSE")"
  printf 'License: MIT\n'
  sed -e '1,2d' -e 's/^$/./' -e 's/^/ /' "$packaging/../../LICENSE"
} >"$root/usr/share/doc/mykeepass/copyright"
chmod 644 "$root/usr/share/doc/mykeepass/copyright"
chmod -R u=rwX,go=rX "$root/usr/share"

# dpkg-shlibdeps wants to run from a source tree; give it a minimal one.
mkdir -p "$work/src/debian"
printf 'Source: mykeepass\n\nPackage: mykeepass\nArchitecture: any\n' \
  >"$work/src/debian/control"
depends=$(
  cd "$work/src" &&
    dpkg-shlibdeps -O "$root/usr/bin/mykeepass" "$root/usr/bin/mykeepass-proxy" \
      2>"$work/shlibdeps.log" |
    sed -n 's/^shlibs:Depends=//p'
) || {
  cat "$work/shlibdeps.log" >&2
  exit 1
}
test -n "$depends"
# Runtime dlopen dependencies for Slint (winit software renderer, Wayland/X11).
# Draws in software, so no GPU driver is required.
depends="$depends, libxcb1, libxkbcommon0, libxkbcommon-x11-0, libwayland-client0, libx11-6, libx11-xcb1, libxcursor1, libxi6, libxrandr2, fontconfig, fonts-dejavu-core | fonts-freefont-ttf | fonts-liberation"
recommends="xdg-desktop-portal"

cat >"$root/DEBIAN/control" <<CONTROL
Package: mykeepass
Version: $version
Architecture: $arch
Maintainer: fanchao <dev@fanchao.dev>
Installed-Size: $(du -sk --exclude=DEBIAN "$root" | cut -f1)
Depends: $depends
Recommends: $recommends
Section: utils
Priority: optional
Homepage: https://github.com/cloudwalkerlabs/mykeepass
Description: Pure-Rust KeePass password manager with WebDAV sync and passkeys
 MyKeePass is a cross-platform KeePass password manager supporting lossless
 KDBX 4.0/4.1 vaults, automatic entry-level WebDAV background sync, and
 drop-in keepassxc-browser autofill and WebAuthn passkeys via mykeepass-proxy.
CONTROL

mkdir -p "$out_dir"
package=$out_dir/mykeepass_${version}_$arch.deb
dpkg-deb --root-owner-group --build "$root" "$package"
echo "$package"
