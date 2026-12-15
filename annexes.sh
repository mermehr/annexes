#!/usr/bin/env bash
# Thin wrapper that delegates all commands to the Python CLI.

set -euo pipefail

script_path="$(realpath -e -- "${BASH_SOURCE[0]}")"
export PYTHONPATH="${script_path%/*}${PYTHONPATH:+:$PYTHONPATH}"
exec python3 -P -m annexes "$@"
