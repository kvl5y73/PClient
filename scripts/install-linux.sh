#!/usr/bin/env bash
# Install the PClient daemon, CLI and systemd unit on Linux.
#
# The desktop UI is distributed as a Tauri package. Build it first with:
#   cd apps/pclient-ui && npm ci && npm run tauri build
#
# Run this installer as root after building the workspace. The authorized desktop
# account defaults to SUDO_USER.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CLIENT_USER="${SUDO_USER:-}"
BINARY_DIR="$ROOT/target/release"
START=1

usage() {
    cat <<'EOF'
Usage: sudo scripts/install-linux.sh [options]

Options:
  --user USER          Desktop account allowed to control the service
  --binary-dir DIR     Directory containing pclientd and pclient
  --no-start           Install without enabling or starting the service
  -h, --help           Show this help
EOF
}

while (($#)); do
    case "$1" in
        --user)
            CLIENT_USER="${2:?--user requires a value}"
            shift 2
            ;;
        --binary-dir)
            BINARY_DIR="${2:?--binary-dir requires a value}"
            shift 2
            ;;
        --no-start)
            START=0
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

if [[ $EUID -ne 0 ]]; then
    echo "run this installer with sudo" >&2
    exit 1
fi
if [[ -z "$CLIENT_USER" ]]; then
    echo "set --user or run the installer through sudo from the desktop account" >&2
    exit 1
fi
if ! id "$CLIENT_USER" >/dev/null 2>&1; then
    echo "unknown desktop account: $CLIENT_USER" >&2
    exit 1
fi
if [[ ! -x "$BINARY_DIR/pclientd" || ! -x "$BINARY_DIR/pclient" ]]; then
    echo "build the workspace first; missing $BINARY_DIR/pclientd or pclient" >&2
    exit 1
fi
if [[ ! -x /usr/sbin/nft ]]; then
    echo "install nftables before PClient (for example: apt install nftables iproute2)" >&2
    exit 1
fi

CLIENT_UID="$(id -u "$CLIENT_USER")"
UNIT_TMP="$(mktemp)"
trap 'rm -f "$UNIT_TMP"' EXIT
sed "s/@CLIENT_UID@/$CLIENT_UID/g" \
    "$ROOT/packaging/linux/pclient.service.in" >"$UNIT_TMP"

install -Dm755 "$BINARY_DIR/pclientd" /usr/sbin/pclientd
install -Dm755 "$BINARY_DIR/pclient" /usr/local/bin/pclient
install -Dm644 "$ROOT/README.md" /usr/share/doc/pclient/README.md
install -Dm644 "$ROOT/docs/ARCHITECTURE.md" /usr/share/doc/pclient/ARCHITECTURE.md
install -Dm644 "$ROOT/pclient.example.toml" /usr/share/doc/pclient/pclient.example.toml
install -Dm644 "$UNIT_TMP" /etc/systemd/system/pclient.service
install -Dm644 "$ROOT/packaging/linux/pclient-early.service" \
    /etc/systemd/system/pclient-early.service
install -d -m 0700 /var/lib/pclient
install -d -m 0755 /etc/pclient

systemctl daemon-reload
systemctl enable pclient-early.service
if [[ "$START" -eq 1 ]]; then
    systemctl enable --now pclient.service
    echo "PClient service started. Authorized desktop UID: $CLIENT_UID ($CLIENT_USER)."
else
    systemctl enable pclient.service
    echo "PClient service installed but not started."
fi
echo "Install the desktop UI package from apps/pclient-ui/src-tauri/target/release/bundle/."
