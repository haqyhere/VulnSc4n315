#!/usr/bin/env bash
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export PYTHONPATH="${ROOT_DIR}/backend/src:${PYTHONPATH:-}"
export VULNSC4NN315_ROOT="${ROOT_DIR}"
exec python3 -m vulnsc4nn315
