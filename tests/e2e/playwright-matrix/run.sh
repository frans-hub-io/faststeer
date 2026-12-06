#!/usr/bin/env bash
set -uo pipefail

here=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
if [ -z "${FASTSTEER_SKIP_NPM:-}" ]; then
  npm ci --prefix "$here" --ignore-scripts --no-audit --no-fund >&2 || exit 1
fi
echo "# playwright slice"
node "$here/slice.mjs"
