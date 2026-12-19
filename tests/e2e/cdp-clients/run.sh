#!/usr/bin/env bash
set -uo pipefail

here=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
venv=${FASTSTEER_CLIENTS_VENV:-$here/.venv}
status=0
export BH_HOME=${BH_HOME:-$(mktemp -d)}

if [ -z "${FASTSTEER_SKIP_NPM:-}" ]; then
  npm ci --prefix "$here" --ignore-scripts --no-audit --no-fund >&2 || exit 1
fi

if [ -z "${FASTSTEER_SKIP_PIP:-}" ]; then
  python3 -m venv "$venv" || exit 1
  "$venv/bin/python" -m pip install --quiet --disable-pip-version-check --require-hashes --no-deps -r "$here/requirements.txt" >&2 || exit 1
fi

for script in puppeteer playwright-cdp first-navigation playwright-mcp faststeer-mcp; do
  echo "# $script"
  if ! node "$here/$script.mjs"; then
    status=1
  fi
done

echo "# browser_use_cdp"
if ! "$venv/bin/python" -I "$here/browser_use_cdp.py"; then
  status=1
fi
exit "$status"
