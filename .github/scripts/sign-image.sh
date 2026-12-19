#!/usr/bin/env bash
set -euo pipefail

usage="usage: sign-image.sh OUT_DIR SBOM_PREFIX DIGEST REPOSITORY..."
out=${1:?$usage}
prefix=${2:?$usage}
digest=${3:?$usage}
shift 3
[ "$#" -gt 0 ] || { echo "$usage" >&2; exit 2; }
[[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "not a digest: $digest" >&2; exit 2; }

here=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
retry="$here/retry.sh"
identity="https://github.com/${GITHUB_REPOSITORY:?}/.github/workflows/release.yml@${GITHUB_REF:?}"
issuer=${OIDC_ISSUER:-https://token.actions.githubusercontent.com}
first=$1

mkdir -p "$out"
platforms=$(docker buildx imagetools inspect "$first@$digest" --format '{{json .Manifest}}' | jq -r '.manifests[] | select(.platform.os == "linux" and .platform.architecture != "unknown") | "\(.platform.architecture) \(.digest)"')
[ -n "$platforms" ] || { echo "no linux platform manifests in $first@$digest" >&2; exit 1; }
while read -r arch platform_digest; do
  syft scan "registry:$first@$platform_digest" \
    -o "spdx-json=$out/$prefix-$arch.spdx.json" \
    -o "cyclonedx-json=$out/$prefix-$arch.cdx.json"
done <<<"$platforms"

for repo in "$@"; do
  "$retry" cosign sign --yes "$repo@$digest"
  "$retry" cosign verify --certificate-identity "$identity" --certificate-oidc-issuer "$issuer" "$repo@$digest" > /dev/null
  while read -r arch platform_digest; do
    "$retry" cosign attest --yes --type spdxjson --predicate "$out/$prefix-$arch.spdx.json" "$repo@$platform_digest"
    "$retry" cosign attest --yes --type cyclonedx --predicate "$out/$prefix-$arch.cdx.json" "$repo@$platform_digest"
  done <<<"$platforms"
  echo "signed and verified $repo@$digest, SBOMs attested for: $(cut -d' ' -f1 <<<"$platforms" | tr '\n' ' ')"
done
