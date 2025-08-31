#!/usr/bin/env bash
set -euo pipefail
FILE="${1:?path to exported file required}"
ROLE="${2:-Weaver}"

# Adjust path if your repo lives elsewhere
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

python3 "$REPO_ROOT/tools/phi_stamp.py" "$FILE" --role "$ROLE"

