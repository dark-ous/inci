#!/usr/bin/env bash
# Run an inci command as the service user, with the service's settings and limits.
set -euo pipefail
if [[ $EUID -ne 0 ]]; then
    echo "Run this with sudo." >&2
    exit 1
fi
# Only "inci pr" may see the GitHub token. The service that runs all day never gets it.
extra=()
if [[ ${1:-} == pr ]]; then
    extra=(-p EnvironmentFile=-/etc/inci/github.env)
fi
exec systemd-run --quiet --pipe --wait --collect --uid=inci --gid=inci \
    -p EnvironmentFile=/etc/inci/inci.env "${extra[@]}" \
    -p StateDirectory=inci -p WorkingDirectory=/var/lib/inci \
    -p ProtectSystem=strict -p ProtectHome=read-only -p NoNewPrivileges=yes \
    /opt/inci/bin/inci "$@"
