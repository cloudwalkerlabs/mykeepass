#!/bin/sh
# Install MyKeePass from the apt repository apt_repo.sh built, on a clean
# Debian or Ubuntu, as its users would, except that the source points at
# REPO_DIR instead of the website.
#
#   check_apt_repo.sh REPO_DIR
#
# Runs as root, in a throwaway container: it changes the system's apt
# sources. apt checks the signatures against mykeepass.gpg alone.
set -eu

if [ $# -ne 1 ]; then
  echo "usage: $0 REPO_DIR" >&2
  exit 2
fi
# apt downloads as the _apt user, which must be able to read it.
repo=/srv/mykeepass-apt
rm -rf "$repo"
cp -R "$1" "$repo"
chmod -R a+rX "$repo"

export DEBIAN_FRONTEND=noninteractive
install -d -m 755 /etc/apt/keyrings
install -m 644 "$repo/mykeepass.gpg" /etc/apt/keyrings/mykeepass.gpg
sed "s|^URIs: .*|URIs: file:$repo|" "$repo/mykeepass.sources" \
  >/etc/apt/sources.list.d/mykeepass.sources
apt-get update
apt-get install -y --no-install-recommends mykeepass
mykeepass --version
mykeepass-proxy --version
test -s /usr/share/doc/mykeepass/copyright
