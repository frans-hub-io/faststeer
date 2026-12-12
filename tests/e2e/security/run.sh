#!/usr/bin/env bash
set -uo pipefail

here=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
suites=${FASTSTEER_SECURITY_SUITES:-n01 n02 n05 n06 n07 n08 n09 n10 n12 n13 n14 n15 n16 n17 n19 n20}
cooldown=${FASTSTEER_SECURITY_COOLDOWN_SECONDS:-62}
status=0

if [ -z "${FASTSTEER_SKIP_NPM:-}" ]; then
  npm ci --prefix "$here" --ignore-scripts --no-audit --no-fund >&2 || exit 1
fi

for suite in $suites; do
  file=""
  for candidate in "$here"/suites/"$suite"-*.mjs; do
    file=$candidate
    break
  done
  if [ ! -f "$file" ]; then
    echo "not ok - $suite has no script"
    status=1
    continue
  fi
  echo "# $(basename "$file")"
  if ! node "$file"; then
    status=1
  fi
  case "$suite" in
    n01 | n02 | n06 | n08 | n09 | n10)
      sleep "$cooldown"
      ;;
  esac
done
exit "$status"
