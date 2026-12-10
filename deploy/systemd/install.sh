#!/usr/bin/env bash
# Install the sipstack executables and systemd units on this host (PKG-005).
#   sudo deploy/systemd/install.sh <dir with vbgw vbgw-media sipproxy>
# It creates the sipstack system user, copies the executables to
# /usr/local/bin and the units to /etc/systemd/system, and puts the example
# env files in /etc/sipstack only where none exist. It enables nothing: edit
# the env files, then systemctl enable --now vbgw-media vbgw.
set -euo pipefail
BIN=${1:?usage: install.sh <dir with the executables>}
HERE=$(cd "$(dirname "$0")" && pwd)
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 2; }
id sipstack >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /var/lib/sipstack --shell /usr/sbin/nologin sipstack
for b in vbgw vbgw-media sipproxy; do
  [ -x "$BIN/$b" ] || { echo "$BIN/$b missing" >&2; exit 2; }
  install -m 0755 "$BIN/$b" /usr/local/bin/$b
  install -m 0644 "$HERE/$b.service" /etc/systemd/system/$b.service
done
install -d -m 0750 -o root -g sipstack /etc/sipstack
for b in vbgw vbgw-media sipproxy; do
  [ -e /etc/sipstack/$b.env ] || install -m 0600 -o root -g root "$HERE/$b.env" /etc/sipstack/$b.env
done
install -d -m 0750 -o sipstack -g sipstack /var/lib/sipstack /var/lib/sipstack/cdr
systemctl daemon-reload
echo "installed; edit /etc/sipstack/*.env, then: systemctl enable --now vbgw-media vbgw"
