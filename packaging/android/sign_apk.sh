#!/usr/bin/env bash
# Sign an AGP-aligned release APK without putting passwords on the command line.
set -euo pipefail

unsigned_apk=${1:?Pass the path to the unsigned APK}
signed_apk=${2:?Pass the destination for the signed APK}
: "${ANDROID_KEYSTORE_BASE64:?Set ANDROID_KEYSTORE_BASE64}"
: "${ANDROID_KEYSTORE_PASSWORD:?Set ANDROID_KEYSTORE_PASSWORD}"
: "${ANDROID_KEY_ALIAS:?Set ANDROID_KEY_ALIAS}"
: "${ANDROID_KEY_PASSWORD:?Set ANDROID_KEY_PASSWORD}"
build_tools="${ANDROID_HOME:?Set ANDROID_HOME}/build-tools/36.0.0"

sign_dir=$(mktemp -d)
trap 'rm -rf "$sign_dir"' EXIT
umask 077
printf '%s' "$ANDROID_KEYSTORE_BASE64" | base64 --decode > "$sign_dir/release.keystore"
unset ANDROID_KEYSTORE_BASE64

"$build_tools/apksigner" sign \
    --ks "$sign_dir/release.keystore" \
    --ks-key-alias "$ANDROID_KEY_ALIAS" \
    --ks-pass env:ANDROID_KEYSTORE_PASSWORD \
    --key-pass env:ANDROID_KEY_PASSWORD \
    --v4-signing-enabled false \
    --out "$sign_dir/mykeepass.apk" "$unsigned_apk"
unset ANDROID_KEYSTORE_PASSWORD ANDROID_KEY_PASSWORD

bash "$(dirname "$0")/check_apk.sh" "$sign_dir/mykeepass.apk"
install -D -m 0644 "$sign_dir/mykeepass.apk" "$signed_apk"
