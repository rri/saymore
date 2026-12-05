#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Removes the saymore hub and everything it created, then checks that nothing is left:
#
#   sudo saymore-hub-uninstall [--yes]        (installed by install.sh; or ./uninstall.sh from the release)
#
# Before running it, remove the hub from your identity in the app (Settings → Hubs → Remove), so
# your devices stop looking for it. This script can't do that: only your devices can sign it.
#
# It deletes the hub's key, its stored conversations and attachments: they can't be recovered.
# Exits 0 only if every check at the end passes; otherwise it lists what is left and exits 1.
set -u

USER_NAME=saymore-hub
DATA=/var/lib/saymore-hub
BIN=/usr/local/bin/saymore-hub
SELF=/usr/local/sbin/saymore-hub-uninstall
UNITS="saymore-hub.service saymore-hub-update.service saymore-hub-update.timer"
UNIT_DIRS="/etc/systemd/system /run/systemd/system"
STAMP=/var/lib/systemd/timers/stamp-saymore-hub-update.timer

yes=no
for a in "$@"; do
	case "$a" in
	--yes | -y) yes=yes ;;
	*) echo "usage: $0 [--yes]" >&2; exit 2 ;;
	esac
done
[ "$(id -u)" = 0 ] || { echo "run as root: sudo $0" >&2; exit 1; }

uid=$(id -u "$USER_NAME" 2>/dev/null || true)
gid=$(getent group "$USER_NAME" | cut -d: -f3)

# Where the hub account can have written. The service is sandboxed (ProtectSystem=strict,
# ProtectHome, PrivateTmp, PrivateDevices): it writes only its state directory and private
# temporary directories. The CLI commands run as the account outside the sandbox and can also
# write to the world-writable directories. Searching only these keeps this fast; searching the
# whole disk took very long on atomic systems (/sysroot/ostree) and big home directories.
SEARCH="$DATA /tmp /var/tmp /dev/shm /run /var/lib /var/cache /var/log /var/spool /var/mail /etc /usr/local /var/usrlocal /opt"

# Files with the hub account's user or group ID in those places.
find_ids() {
	[ -n "$uid$gid" ] || return 0
	match="-uid ${uid:-none}"
	[ -n "$uid" ] || match=
	[ -n "$gid" ] && match="${match:+$match -o }-gid $gid"
	for d in $SEARCH; do
		[ -d "$d" ] || continue
		# shellcheck disable=SC2086
		find "$d" -xdev \( $match \) -print 2>/dev/null
	done | sort -u
}

# Files of the hub's account anywhere on local filesystems (it should own nothing outside $DATA).
owned() {
	find_ids | grep -v "^$DATA\(/\|$\)"
}

# Everything this script will remove, so the confirmation shows it.
paths() {
	for p in "$BIN" "$BIN.prev" "$BIN.new" "$DATA" "$STAMP" "$SELF"; do
		[ -e "$p" ] || [ -L "$p" ] && echo "$p"
	done
	for d in $UNIT_DIRS; do
		for u in $UNITS; do
			[ -e "$d/$u" ] || [ -L "$d/$u" ] && echo "$d/$u"
			[ -d "$d/$u.d" ] && echo "$d/$u.d"
		done
		for w in "$d"/*.wants "$d"/*.requires; do
			for u in $UNITS; do [ -L "$w/$u" ] && echo "$w/$u"; done
		done
	done
	return 0
}

echo "This removes the saymore hub from this machine. Looking for its files…"
if [ -x "$BIN" ] && [ -f "$DATA/hub.key" ]; then
	runuser -u "$USER_NAME" -- env SAYMORE_HUB_DIR="$DATA" "$BIN" status 2>/dev/null | grep -E '^(hub key|owner pool|UDP port)' | sed 's/^/  /'
	echo "  If the owner pool above is yours, remove this hub in the app first (Settings → Hubs)."
fi
echo
echo "To be deleted:"
paths | sed 's/^/  /'
extra=$(owned)
[ -n "$extra" ] && echo "$extra" | sed 's/^/  (owned by the hub account) /'
[ -n "$uid$gid" ] && echo "  the system account and group $USER_NAME"
echo "  the router's port mapping for the hub, if the router answers"
[ -s "$DATA/firewall" ] && echo "  the firewall rules the installer added: $(awk '{print $1, $2, $3 "/udp"}' "$DATA/firewall" | tr '\n' ';')"
echo
FIREWALL=$(cat "$DATA/firewall" 2>/dev/null || true)
if [ "$yes" != yes ]; then
	printf 'The hub key and stored conversations cannot be recovered. Type "delete" to go on: '
	read -r answer || answer=
	[ "$answer" = delete ] || { echo "Nothing was changed."; exit 1; }
fi

step() { echo "- $*"; }

step "stopping and disabling the services"
for u in saymore-hub-update.timer saymore-hub-update.service saymore-hub.service; do
	systemctl disable --now "$u" >/dev/null 2>&1 || true
done

if [ -x "$BIN" ] && [ -f "$DATA/hub.key" ] && [ -n "$uid" ]; then
	step "deleting the router's port mapping"
	timeout 60 runuser -u "$USER_NAME" -- env SAYMORE_HUB_DIR="$DATA" "$BIN" unmap 2>&1 | sed 's/^/  /' || true
fi

if [ -n "$FIREWALL" ]; then
	step "closing the hub's port in the firewall"
	echo "$FIREWALL" | while read -r tool zone port; do
		case "$tool" in
		firewalld) firewall-cmd --permanent --zone="$zone" --remove-port="$port/udp" >/dev/null 2>&1 || true ;;
		ufw) ufw delete allow "$port/udp" >/dev/null 2>&1 || true ;;
		esac
	done
	command -v firewall-cmd >/dev/null && firewall-cmd --reload >/dev/null 2>&1 || true
fi

if [ -n "$uid" ]; then
	step "ending the hub account's processes"
	pkill -KILL -u "$uid" 2>/dev/null || true
	i=0
	while pgrep -u "$uid" >/dev/null 2>&1 && [ $i -lt 20 ]; do sleep 0.5; i=$((i + 1)); done
fi

step "removing the service files"
for p in $(paths); do
	case "$p" in "$SELF") ;; *) rm -rf -- "$p" ;; esac
done
systemctl daemon-reload
for u in $UNITS; do systemctl reset-failed "$u" >/dev/null 2>&1 || true; done

if [ -n "$extra" ]; then
	step "removing other files of the hub account"
	echo "$extra" | while IFS= read -r p; do rm -rf -- "$p"; done
fi

if [ -n "$uid" ]; then
	step "removing the account $USER_NAME"
	userdel "$USER_NAME" 2>/dev/null || true
fi
getent group "$USER_NAME" >/dev/null && groupdel "$USER_NAME" 2>/dev/null

# ---- checks ----------------------------------------------------------------------------------
left=$(
	paths | grep -vx "$SELF"
	getent passwd "$USER_NAME" >/dev/null && echo "account $USER_NAME"
	getent group "$USER_NAME" >/dev/null && echo "group $USER_NAME"
	[ -n "$uid" ] && pgrep -u "$uid" >/dev/null 2>&1 && echo "processes of uid $uid"
	find_ids
	for u in $UNITS; do
		systemctl cat "$u" >/dev/null 2>&1 && echo "systemd still knows $u"
	done
	echo "$FIREWALL" | while read -r tool zone port; do
		case "$tool" in
		firewalld) firewall-cmd --permanent --zone="$zone" --query-port="$port/udp" >/dev/null 2>&1 && echo "firewalld zone $zone still allows UDP $port" ;;
		ufw) ufw status 2>/dev/null | grep -q "^$port/udp" && echo "ufw still allows UDP $port" ;;
		esac
	done
	true
)
if [ -n "$left" ]; then
	echo
	echo "Not everything was removed:" >&2
	echo "$left" | sed 's/^/  /' >&2
	exit 1
fi
rm -f -- "$SELF"
echo
echo "The saymore hub is fully removed."
echo "Left on purpose: the system journal's log lines for the hub, which age out with the rest of"
echo "the journal, and the unpacked release folder, wherever you put it."
exit 0
