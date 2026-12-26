#!/usr/bin/env bash
# Install or update Inci as a systemd service. Run from a clone: sudo deploy/install.sh
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
    echo "Run this with sudo." >&2
    exit 1
fi
for tool in python3 systemctl setfacl git; do
    if ! command -v "$tool" >/dev/null; then
        echo "Missing: $tool. On Debian or Ubuntu: apt install python3-venv acl git" >&2
        exit 1
    fi
done
if ! python3 -c 'import sys, ensurepip; sys.exit(sys.version_info < (3, 11))' 2>/dev/null; then
    echo "Python 3.11 or newer with venv is required (apt install python3-venv)." >&2
    exit 1
fi

repo=$(cd "$(dirname "$0")/.." && pwd)

if ! id inci >/dev/null 2>&1; then
    useradd --system --user-group --no-create-home --home-dir /var/lib/inci \
        --shell /usr/sbin/nologin inci
fi

# The code belongs to root, so the agent cannot modify itself.
[[ -x /opt/inci/bin/python ]] || python3 -m venv /opt/inci
/opt/inci/bin/pip install --quiet --upgrade "$repo"

# Only root can read the tokens; systemd passes them to the service.
install -d -m 0755 /etc/inci
if [[ ! -e /etc/inci/inci.env ]]; then
    install -m 0600 "$repo/.env.example" /etc/inci/inci.env
fi

# Your own rules. Not used until INCI_RULES_DIR is set to this folder.
if [[ ! -d /etc/inci/rules ]]; then
    install -d -m 0755 /etc/inci/rules
    install -m 0644 "$repo/rules/example.md" /etc/inci/rules/example.md
fi

install -m 0644 "$repo/deploy/inci.service" /etc/systemd/system/inci.service
install -m 0755 "$repo/deploy/inci-wrapper.sh" /usr/local/bin/inci
systemctl daemon-reload

if systemctl is-active --quiet inci; then
    systemctl restart inci
    echo "Updated and restarted."
else
    cat <<'NEXT'
Installed. Next:
  1. sudo nano /etc/inci/inci.env          add tokens and log paths
  2. sudo deploy/grant-read.sh /var/log/myapp /srv/myapp
  3. sudo inci check --live
  4. sudo systemctl enable --now inci
NEXT
fi
