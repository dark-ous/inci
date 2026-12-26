#!/usr/bin/env bash
# Give the inci user read-only access to folders: sudo deploy/grant-read.sh /var/log/myapp ...
set -euo pipefail
if [[ $EUID -ne 0 || $# -eq 0 ]]; then
    echo "Usage: sudo $0 FOLDER..." >&2
    exit 1
fi
for folder in "$@"; do
    folder=$(realpath -e -- "$folder")
    if [[ ! -d $folder || $folder == / ]]; then
        echo "Not a usable folder: $folder" >&2
        exit 1
    fi
    # Existing files, then a default so that new and rotated files are readable too.
    setfacl -R -m u:inci:rX -- "$folder"
    find "$folder" -type d -exec setfacl -d -m u:inci:rX -- {} +
    # Secrets files stay closed to the agent even if it is compromised.
    find "$folder" -type f \( -name '.env*' -o -name '*.pem' -o -name '*.key' \) \
        -exec setfacl -m u:inci:--- -- {} +
    # Allow passing through parent folders, without listing them.
    parent=$(dirname "$folder")
    while [[ $parent != / ]]; do
        runuser -u inci -- test -x "$parent" || setfacl -m u:inci:--x -- "$parent"
        parent=$(dirname "$parent")
    done
    echo "inci can read $folder"
done
