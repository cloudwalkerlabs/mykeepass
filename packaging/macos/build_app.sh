#!/bin/sh
# Assemble MyKeePass.app from the desktop app and Native Messaging proxy
# binaries and pack it into a DMG.
#
#   build_app.sh VERSION BUILD DMG LICENSES RELEASE_DIR...
#
# Each RELEASE_DIR is cargo's release directory for one architecture (e.g.
# target/aarch64-apple-darwin/release), holding mykeepass and mykeepass-proxy;
# with more than one, lipo joins each into a universal binary. The app is
# Contents/MacOS/MyKeePass and the proxy Contents/MacOS/mykeepass-proxy.
# LICENSES is the THIRD_PARTY_LICENSES.html cargo-about wrote (about.toml).
# VERSION is MAJOR.MINOR.PATCH and BUILD a number. Writes the DMG and leaves
# MyKeePass.app next to it. Needs macOS: lipo, iconutil, codesign and hdiutil.
#
# The bundle is signed with MYKEEPASS_CODESIGN_IDENTITY, an identity in the
# keychain (the Build workflow's self-signed "Cloudwalker Labs Code Signing"
# certificate), or ad hoc without it.
set -eu

if [ $# -lt 5 ]; then
  echo "usage: $0 VERSION BUILD DMG LICENSES RELEASE_DIR..." >&2
  exit 2
fi
version=$1
build=$2
dmg=$3
licenses=$4
shift 4
out_dir=$(dirname "$dmg")

packaging=$(cd "$(dirname "$0")" && pwd)
assets=$packaging/../../assets
# Keep in step with MACOSX_DEPLOYMENT_TARGET in the Build workflow.
minimum=${MACOSX_DEPLOYMENT_TARGET:-12.0}

mkdir -p "$out_dir"
app=$out_dir/MyKeePass.app
rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
apps=
proxies=
for dir in "$@"; do
  # The Native Messaging proxy must stay lightweight and never link Slint.
  if LC_ALL=C grep -aq i_slint_backend_winit "$dir/mykeepass-proxy"; then
    echo "build_app.sh: $dir/mykeepass-proxy has the UI in it; build it with cargo build -p mykeepass-proxy alone" >&2
    exit 1
  fi
  apps="$apps $dir/mykeepass"
  proxies="$proxies $dir/mykeepass-proxy"
done
# shellcheck disable=SC2086 # Word splitting is wanted; paths have no spaces.
lipo -create -output "$app/Contents/MacOS/MyKeePass" $apps
# shellcheck disable=SC2086
lipo -create -output "$app/Contents/MacOS/mykeepass-proxy" $proxies
sed -e "s|@VERSION@|$version|" -e "s|@BUILD@|$build|" \
  -e "s|@MINIMUM_SYSTEM_VERSION@|$minimum|" \
  "$packaging/Info.plist.in" >"$app/Contents/Info.plist"
plutil -lint "$app/Contents/Info.plist"
printf 'APPL????' >"$app/Contents/PkgInfo"
iconutil -c icns -o "$app/Contents/Resources/AppIcon.icns" \
  "$assets/macos/AppIcon.iconset"
cp "$licenses" "$app/Contents/Resources/THIRD_PARTY_LICENSES.html"
cp "$packaging/../../LICENSE" "$app/Contents/Resources/LICENSE"
identity=${MYKEEPASS_CODESIGN_IDENTITY:--}
# Nested code first: signing the bundle seals the proxy's signature into it.
codesign --force --sign "$identity" --identifier dev.fanchao.MyKeePass.proxy \
  "$app/Contents/MacOS/mykeepass-proxy"
codesign --force --sign "$identity" --identifier dev.fanchao.MyKeePass "$app"
codesign --verify --strict --verbose=2 "$app"

staging=$(mktemp -d)
trap 'rm -rf "$staging"' EXIT
cp -R "$app" "$staging/"
ln -s /Applications "$staging/Applications"
rm -f "$dmg"
hdiutil create -volname MyKeePass -srcfolder "$staging" -format UDZO "$dmg"
echo "$dmg"
