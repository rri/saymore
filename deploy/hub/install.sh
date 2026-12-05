#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Installs the saymore hub as a systemd service. Run from the unpacked release, as root:
#
#   sudo ./install.sh [--port PORT]
#
# Then add the hub to your identity:  sudo -u saymore-hub saymore-hub pair
set -eu
cd "$(dirname "$0")"
[ "$(id -u)" = 0 ] || { echo "run as root: sudo ./install.sh" >&2; exit 1; }
command -v systemctl >/dev/null || { echo "saymore-hub needs systemd" >&2; exit 1; }
./saymore-hub version >/dev/null || { echo "this saymore-hub binary doesn't run on this machine" >&2; exit 1; }

id saymore-hub >/dev/null 2>&1 || useradd --system --home-dir /var/lib/saymore-hub --no-create-home --shell /usr/sbin/nologin saymore-hub
install -d -m 700 -o saymore-hub -g saymore-hub /var/lib/saymore-hub
install -m 755 saymore-hub /usr/local/bin/saymore-hub
install -D -m 755 uninstall.sh /usr/local/sbin/saymore-hub-uninstall
install -m 644 saymore-hub.service saymore-hub-update.service saymore-hub-update.timer /etc/systemd/system/
systemctl daemon-reload

if [ ! -f /var/lib/saymore-hub/hub.key ]; then
	runuser -u saymore-hub -- env SAYMORE_HUB_DIR=/var/lib/saymore-hub /usr/local/bin/saymore-hub init "$@"
fi
systemctl enable --now saymore-hub.service saymore-hub-update.timer

# Open the hub's UDP port in the firewall, and note what was opened so the uninstaller can
# close exactly that.
port=$(runuser -u saymore-hub -- env SAYMORE_HUB_DIR=/var/lib/saymore-hub /usr/local/bin/saymore-hub status | awk '/^UDP port/ {print $3}')
opened=/var/lib/saymore-hub/firewall
: >"$opened"
if [ -n "$port" ] && command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
	zones=$( (firewall-cmd --get-default-zone; firewall-cmd --get-active-zones | grep -v '^[[:space:]]') | sort -u)
	for z in $zones; do
		firewall-cmd --permanent --zone="$z" --add-port="$port/udp" >/dev/null && echo "firewalld $z $port" >>"$opened"
	done
	firewall-cmd --reload >/dev/null
	echo "Opened UDP port $port in firewalld (zones: $(echo $zones))."
elif [ -n "$port" ] && command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q '^Status: active'; then
	ufw allow "$port/udp" comment saymore-hub >/dev/null && echo "ufw - $port" >>"$opened"
	echo "Opened UDP port $port in ufw."
fi
chown saymore-hub:saymore-hub "$opened"
sleep 3
runuser -u saymore-hub -- env SAYMORE_HUB_DIR=/var/lib/saymore-hub /usr/local/bin/saymore-hub status
echo
echo "Next: add this hub to your identity:"
echo "  sudo -u saymore-hub SAYMORE_HUB_DIR=/var/lib/saymore-hub saymore-hub pair"
echo "To remove it completely later:  sudo saymore-hub-uninstall"
