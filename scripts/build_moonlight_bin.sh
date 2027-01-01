#!/usr/bin/env bash
# Build both Moonlight executables. No signing keys or device access required.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
exec "${PYTHON:-python3}" -B -X utf8 "$root/src/moonlight/scripts/build.py" --audit "$@"
