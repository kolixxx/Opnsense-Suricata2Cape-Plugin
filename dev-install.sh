#!/bin/sh
set -eu

# Suricata2Cape - developer install helper for OPNsense (copy/paste friendly).
#
# Usage (on OPNsense as root):
#   1) copy this folder to the firewall, e.g.  scp -r OPNsenseSuricata2Cape root@FIREWALL:/root/
#   2) cd /root/OPNsenseSuricata2Cape && sh ./dev-install.sh
#
# Alternative (git): REPO_URL=https://github.com/kolixxx/Opnsense-Suricata2Cape-Plugin.git sh ./dev-install.sh
#

REPO_URL="${REPO_URL:-}"
INSTALL_DIR="${INSTALL_DIR:-/root/OPNsenseSuricata2Cape}"

if [ "$(id -u)" -ne 0 ]; then
  echo "ERROR: run as root on OPNsense" >&2
  exit 1
fi

# Local mode: the script lies inside an unpacked copy of the plugin (has ./src/opnsense).
# This is the simplest way: copy the folder to the firewall (scp) and run "sh dev-install.sh".
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
if [ -d "$SCRIPT_DIR/src/opnsense" ] && [ -z "$REPO_URL" ]; then
  INSTALL_DIR="$SCRIPT_DIR"
  echo "Using local plugin copy: $INSTALL_DIR" >&2
else
  # Git mode: REPO_URL must point at the repository that holds this plugin.
  if [ -z "$REPO_URL" ]; then
    echo "ERROR: run this script from inside the plugin folder (it must contain ./src/opnsense)," >&2
    echo "       or set REPO_URL=https://github.com/kolixxx/Opnsense-Suricata2Cape-Plugin.git" >&2
    exit 1
  fi
  if ! command -v git >/dev/null 2>&1; then
    echo "Installing git..." >&2
    pkg update -q
    pkg install -y git
  fi
  if [ ! -d "$INSTALL_DIR/.git" ]; then
    echo "Cloning repo to: $INSTALL_DIR" >&2
    rm -rf "$INSTALL_DIR"
    git clone "$REPO_URL" "$INSTALL_DIR"
  fi
  echo "Updating repo..." >&2
  git -C "$INSTALL_DIR" pull --ff-only
  echo "Using plugin git commit: $(git -C "$INSTALL_DIR" rev-parse --short HEAD) $(git -C "$INSTALL_DIR" log -1 --format=%s)" >&2
fi

echo "Checking Perl runtime for suricata2cuckoo.pl..." >&2
PERL_BIN=""
if command -v perl >/dev/null 2>&1; then
  PERL_BIN="$(command -v perl)"
elif [ -x /usr/local/bin/perl ]; then
  PERL_BIN=/usr/local/bin/perl
fi
if [ -z "$PERL_BIN" ]; then
  echo "WARNING: perl not found. Install deps before starting the daemon:" >&2
  echo "  pkg install -y git p5-libwww p5-HTTP-Message p5-XML-XPath p5-File-LibMagic" >&2
  echo "  (add p5-LWP-Protocol-https if Cuckoo API URL uses https://)" >&2
elif ! "$PERL_BIN" -e 'require LWP::UserAgent; require HTTP::Request::Common; require XML::XPath; 1' 2>/dev/null; then
  echo "WARNING: required Perl modules missing (daemon will fail until installed):" >&2
  echo "  pkg install -y p5-libwww p5-HTTP-Message p5-XML-XPath p5-File-LibMagic" >&2
  echo "  (add p5-LWP-Protocol-https for https:// API URLs)" >&2
fi

echo "Installing plugin files..." >&2
cp -a "$INSTALL_DIR/src/opnsense/"* /usr/local/opnsense/
cp -a "$INSTALL_DIR/src/etc/"* /usr/local/etc/

echo "Setting permissions..." >&2
chmod 0755 /usr/local/etc/rc.d/suricata2cuckoo
chmod 0755 /usr/local/etc/suricata2cuckoo/suricata2cuckoo.pl
chmod 0755 /usr/local/opnsense/scripts/OPNsense/Suricata2Cuckoo/apply.php
chmod 0755 /usr/local/opnsense/scripts/OPNsense/Suricata2Cuckoo/ensure_config_defaults.php
chmod 0755 /usr/local/opnsense/scripts/OPNsense/Suricata2Cuckoo/diagnose.sh
chmod 0644 /usr/local/etc/configd/actions.d/actions_suricata2cuckoo.conf 2>/dev/null || true

echo "Restarting configd + clearing caches..." >&2
service configd restart
rm -f /tmp/opnsense_menu_cache.xml
rm -f /usr/local/opnsense/mvc/app/cache/*.php

mkdir -p /usr/local/etc/suricata2cuckoo
echo "Ensuring suricata2cuckoo defaults in config.xml (so the template can render)..." >&2
if /usr/local/opnsense/scripts/OPNsense/Suricata2Cuckoo/ensure_config_defaults.php; then
  :
else
  echo "WARNING: ensure_config_defaults.php failed — open Suricata2Cape in the GUI once and Save." >&2
fi

echo "Rendering /usr/local/etc/suricata2cuckoo/suricata2cuckoo.conf from template..." >&2
if [ -x /usr/local/sbin/configctl ]; then
  if /usr/local/sbin/configctl template reload OPNsense/Suricata2Cuckoo; then
    echo "Template OK." >&2
    if [ ! -s /usr/local/etc/suricata2cuckoo/suricata2cuckoo.conf ]; then
      echo "WARNING: suricata2cuckoo.conf missing or empty after template reload." >&2
    fi
  else
    echo "WARNING: template reload failed — open Services -> Suricata2Cape, enable plugin, Save + Apply once." >&2
  fi
else
  echo "WARNING: configctl not found; create config via GUI Apply." >&2
fi

echo
echo "OK: Suricata2Cape dev files installed."
echo "Next:"
echo "  0) If Perl check above warned: pkg install -y p5-libwww p5-HTTP-Message p5-XML-XPath p5-File-LibMagic (+ p5-LWP-Protocol-https for https API)"
echo "  1) Services -> Intrusion Detection -> Settings: enable IDS, pick interfaces, Apply"
echo "  2) Services -> Intrusion Detection -> Administration: enable EVE syslog + EVE HTTP, Apply"
echo "  3) Services -> Suricata2Cape: configure + Apply"
echo "  4) If you change IDS settings later, click Apply in Suricata2Cape once afterwards"
