#!/usr/bin/env bash
set -uo pipefail

here=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
echo "# fastproof-fixture unit tests"
node --test "$here/server.test.mjs" >&2 || exit 1
echo "# fastproof signals"
node "$here/e2e.mjs"
