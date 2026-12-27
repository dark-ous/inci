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
# With a terminal, Ctrl+C has to reach "inci ui" itself, or it would keep running unseen.
if [[ ${1:-} == ui ]]; then
    extra+=(--pty)
fi
# The same extra groups as the service, so that "inci check" sees what the service will see.
groups=$(systemctl show --property=SupplementaryGroups --value inci.service 2>/dev/null || true)
if [[ -n $groups ]]; then
    extra+=(-p "SupplementaryGroups=$groups")
fi
exec systemd-run --quiet --pipe --wait --collect --uid=inci --gid=inci \
    -p EnvironmentFile=/etc/inci/inci.env "${extra[@]}" \
    -p StateDirectory=inci -p WorkingDirectory=/var/lib/inci \
    -p ProtectSystem=strict -p ProtectHome=read-only -p NoNewPrivileges=yes \
    /opt/inci/bin/inci "$@"
