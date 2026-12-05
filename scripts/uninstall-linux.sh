#!/usr/bin/env bash
# Stop PClient, explicitly remove its kernel block, and uninstall its files.
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
    echo "run this uninstaller with sudo" >&2
    exit 1
fi
if [[ ! -x /usr/sbin/pclientd ]]; then
    echo "/usr/sbin/pclientd is not installed" >&2
    exit 1
fi

systemctl disable --now pclient.service 2>/dev/null || true
systemctl disable pclient-early.service 2>/dev/null || true
# Recovery is an explicit administrator action. The daemon refuses to remove the block
# while another service or recovery process holds the state lock.
/usr/sbin/pclientd --recover --state-dir /var/lib/pclient

rm -f /etc/systemd/system/pclient.service
rm -f /etc/systemd/system/pclient-early.service
rm -f /usr/sbin/pclientd
rm -f /usr/local/bin/pclient
rm -rf /usr/share/doc/pclient
rm -rf /var/lib/pclient
rmdir /etc/pclient 2>/dev/null || true
systemctl daemon-reload
echo "PClient removed and direct networking restored."
