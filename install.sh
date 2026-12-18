#!/bin/sh
# Suricata2Cape: one-command install on OPNsense (run as root).
#
#   fetch -o - https://raw.githubusercontent.com/kolixxx/Opnsense-Suricata2Cape-Plugin/v0.2.1/install.sh | sh
#
# Installs the Perl dependencies, downloads the plugin release named in VERSION
# (the same tag this file was fetched from) and runs dev-install.sh from it.
# Another release: VERSION=v0.2.1 sh install.sh
set -eu

REPO="kolixxx/Opnsense-Suricata2Cape-Plugin"
VERSION="${VERSION:-v0.2.1}"

[ "$(id -u)" -eq 0 ] || { echo "ERROR: run as root on OPNsense" >&2; exit 1; }
[ -d /usr/local/opnsense ] || { echo "ERROR: this is not OPNsense (/usr/local/opnsense missing)" >&2; exit 1; }

echo "== Suricata2Cape $VERSION from github.com/$REPO"

echo "== Perl dependencies"
pkg install -y p5-libwww p5-HTTP-Message p5-XML-XPath
# Optional: without it the daemon does not detect file types and CAPE chooses itself.
pkg install -y p5-File-LibMagic || echo "WARNING: p5-File-LibMagic not installed; file type detection is off (CAPE will detect types itself)." >&2
perl -MLWP::UserAgent -MHTTP::Request::Common -MXML::XPath -MJSON::PP -e 1 \
  || { echo "ERROR: Perl modules still missing, see messages above" >&2; exit 1; }

TMP="$(mktemp -d /tmp/suricata2cape.XXXXXX)"
trap 'rm -rf "$TMP"' EXIT INT TERM

echo "== Downloading $VERSION"
fetch -q -o "$TMP/plugin.tar.gz" "https://github.com/$REPO/archive/refs/tags/$VERSION.tar.gz"
tar -xzf "$TMP/plugin.tar.gz" -C "$TMP"
SRC="$(find "$TMP" -mindepth 1 -maxdepth 1 -type d | head -n 1)"
[ -f "$SRC/dev-install.sh" ] && [ -d "$SRC/src/opnsense" ] || { echo "ERROR: unexpected archive layout" >&2; exit 1; }

echo "== Installing plugin files"
sh "$SRC/dev-install.sh"

echo
echo "Installed Suricata2Cape $VERSION."
echo "Next: prepare the CAPE host and get an API token (README, step 1), then configure Services -> Suricata2Cape and click Apply."
