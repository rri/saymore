#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Installs the saymore hub as a systemd service. Run from the unpacked release, as root:
#
#   sudo ./install.sh
#
# First it checks that this computer can host a hub (D39): a public IPv6 address and route,
# a UDP port from 5051–5060 free, the port open in this machine's firewall, and packets from the internet
# arriving (a probe from saymore.fyi). If any check fails, it says what's missing, undoes what it
# changed, and installs nothing.
#
# Then add the hub to your identity:  sudo -u saymore-hub SAYMORE_HUB_DIR=/var/lib/saymore-hub saymore-hub pair
set -eu
cd "$(dirname "$0")"
[ "$(id -u)" = 0 ] || { echo "run as root: sudo ./install.sh" >&2; exit 1; }
command -v systemctl >/dev/null || { echo "saymore-hub needs systemd" >&2; exit 1; }
./saymore-hub version >/dev/null || { echo "this saymore-hub binary doesn't run on this machine" >&2; exit 1; }

# A hub that is already installed is stopped for the checks (they need its port) and started
# again if they fail.
was_running=no
if systemctl is-active --quiet saymore-hub.service; then
	was_running=yes
	systemctl stop saymore-hub.service
fi

opened=""
fail() {
	# Undo the firewall changes; nothing else has been installed yet.
	echo "$opened" | while read -r tool zone port; do
		case "$tool" in
		firewalld) firewall-cmd --permanent --zone="$zone" --remove-port="$port/udp" >/dev/null 2>&1 || true ;;
		ufw) ufw delete allow "$port/udp" >/dev/null 2>&1 || true ;;
		esac
	done
	[ -n "$opened" ] && command -v firewall-cmd >/dev/null && firewall-cmd --reload >/dev/null 2>&1 || true
	[ "$was_running" = yes ] && systemctl start saymore-hub.service
	echo
	echo "The hub was not installed." >&2
	exit 1
}

echo "Checking that this computer can host a hub…"
# The existing hub's port, or the first free one from 5051–5060 for a new hub.
PORT=$(SAYMORE_HUB_DIR=/var/lib/saymore-hub ./saymore-hub port) || fail
./saymore-hub check --port "$PORT" || fail

# Open the port in this machine's firewall, noting what was opened so the uninstaller can close
# exactly that.
if command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
	# Zone names only: newer firewalld writes "FedoraWorkstation (default)" on that line.
	zones=$( (firewall-cmd --get-default-zone; firewall-cmd --get-active-zones | awk '!/^[[:space:]]/ {print $1}') | sort -u)
	for z in $zones; do
		if ! firewall-cmd --permanent --zone="$z" --query-port="$PORT/udp" >/dev/null 2>&1; then
			firewall-cmd --permanent --zone="$z" --add-port="$PORT/udp" >/dev/null || { echo "firewalld refused to open UDP $PORT in zone $z." >&2; fail; }
			opened="$opened${opened:+
}firewalld $z $PORT"
		fi
	done
	firewall-cmd --reload >/dev/null || fail
	echo "ok  UDP port $PORT open in firewalld (zones: $(echo $zones))"
elif command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q '^Status: active'; then
	if ! ufw status | grep -q "^$PORT/udp"; then
		ufw allow "$PORT/udp" comment saymore-hub >/dev/null || { echo "ufw refused to open UDP $PORT." >&2; fail; }
		opened="ufw - $PORT"
	fi
	echo "ok  UDP port $PORT open in ufw"
fi

./saymore-hub check --port "$PORT" --probe || fail

id saymore-hub >/dev/null 2>&1 || useradd --system --home-dir /var/lib/saymore-hub --no-create-home --shell /usr/sbin/nologin saymore-hub
install -d -m 700 -o saymore-hub -g saymore-hub /var/lib/saymore-hub
install -m 755 saymore-hub /usr/local/bin/saymore-hub
install -D -m 755 uninstall.sh /usr/local/sbin/saymore-hub-uninstall
install -m 644 saymore-hub.service saymore-hub-update.service saymore-hub-update.timer /etc/systemd/system/
systemctl daemon-reload
if [ -n "$opened" ]; then
	echo "$opened" >>/var/lib/saymore-hub/firewall
	chown saymore-hub:saymore-hub /var/lib/saymore-hub/firewall
fi

if [ ! -f /var/lib/saymore-hub/hub.key ]; then
	runuser -u saymore-hub -- env SAYMORE_HUB_DIR=/var/lib/saymore-hub /usr/local/bin/saymore-hub init --port "$PORT"
fi
systemctl enable --now saymore-hub.service saymore-hub-update.timer
sleep 3
runuser -u saymore-hub -- env SAYMORE_HUB_DIR=/var/lib/saymore-hub /usr/local/bin/saymore-hub status
echo
echo "Next: add this hub to your identity:"
echo "  sudo -u saymore-hub SAYMORE_HUB_DIR=/var/lib/saymore-hub saymore-hub pair"
echo "To remove it completely later:  sudo saymore-hub-uninstall"
