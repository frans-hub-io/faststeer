# Releases and verification

Every FastSteer release is built from a `vX.Y.Z` tag on `main` by the
[release workflow](https://github.com/frans-hub-io/faststeer/blob/main/.github/workflows/release.yml), after the full
CI run on the same commit. Release candidates (`vX.Y.Z-rc.N`) go through the same workflow and are marked as
pre-releases.

## What a release publishes

| Artifact | Where | Architectures |
|---|---|---|
| Broker image | `docker.io/franshub/faststeer:<version>`, mirrored to `ghcr.io/frans-hub-io/faststeer` | linux/amd64, linux/arm64 |
| Playwright server images | `docker.io/franshub/faststeer-playwright-server:<Playwright version>-<version>`, mirrored to `ghcr.io/frans-hub-io/faststeer-playwright-server` | linux/amd64, linux/arm64 |
| Helm chart | `oci://ghcr.io/frans-hub-io/charts/faststeer`, version `<version>` | |
| SBOMs, checksums | the [GitHub release](https://github.com/frans-hub-io/faststeer/releases) | |

A final release also moves the `<major>.<minor>` tag of the broker image. Tags of a release are never overwritten by a
later one, and the chart's default values pin every image by digest. The digests of the images and the chart are listed
under **Artifacts** in the [GitHub release](https://github.com/frans-hub-io/faststeer/releases) of each version; the
[release notes](release-notes.md) on this site link to it.

## Verify the signatures

Images, the chart and `SHA256SUMS` are signed with [Sigstore](https://www.sigstore.dev/) keyless signing. The
signature names the release workflow and the tag that ran it. With [cosign](https://docs.sigstore.dev/cosign/) 3.x
(cosign 2.x does not find signatures made by cosign 3):

```sh
VERSION=0.1.1
IDENTITY="https://github.com/frans-hub-io/faststeer/.github/workflows/release.yml@refs/tags/v$VERSION"
ISSUER=https://token.actions.githubusercontent.com

cosign verify --certificate-identity "$IDENTITY" --certificate-oidc-issuer "$ISSUER" \
  docker.io/franshub/faststeer:$VERSION
cosign verify --certificate-identity "$IDENTITY" --certificate-oidc-issuer "$ISSUER" \
  docker.io/franshub/faststeer-playwright-server:1.65.1-$VERSION
cosign verify --certificate-identity "$IDENTITY" --certificate-oidc-issuer "$ISSUER" \
  ghcr.io/frans-hub-io/charts/faststeer:$VERSION
```

For the files of the GitHub release, download the ones you need together with `SHA256SUMS` and
`SHA256SUMS.sigstore.json`. Verify the signature of `SHA256SUMS` first, then check the downloaded files against it;
`--ignore-missing` skips the files of the release you did not download:

```sh
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity "$IDENTITY" --certificate-oidc-issuer "$ISSUER" SHA256SUMS
sha256sum --ignore-missing -c SHA256SUMS
```

On macOS without GNU coreutils, use `shasum -a 256 --ignore-missing -c SHA256SUMS`.

## SBOMs and provenance

Each platform of each image carries SPDX and CycloneDX SBOM attestations, and the GitHub release has the same files
plus an SBOM of the source tree. Read the SBOM of one platform with:

```sh
DIGEST=$(docker buildx imagetools inspect docker.io/franshub/faststeer:$VERSION --format '{{json .Manifest}}' \
  | jq -r '.manifests[] | select(.platform.architecture == "amd64") | .digest')
cosign verify-attestation --type spdxjson --certificate-identity "$IDENTITY" --certificate-oidc-issuer "$ISSUER" \
  docker.io/franshub/faststeer@$DIGEST | jq -r .payload | base64 -d | jq .predicate
```

Build provenance (SLSA) is attested for the images, the chart and the release files. With the
[GitHub CLI](https://cli.github.com/):

```sh
gh attestation verify oci://ghcr.io/frans-hub-io/faststeer:$VERSION --repo frans-hub-io/faststeer
gh attestation verify oci://ghcr.io/frans-hub-io/charts/faststeer:$VERSION --repo frans-hub-io/faststeer
gh attestation verify SHA256SUMS --repo frans-hub-io/faststeer
```

## Check the chart digest

`helm pull oci://ghcr.io/frans-hub-io/charts/faststeer --version $VERSION` prints the digest of the chart it
downloaded; it must equal the chart digest listed in the GitHub release. The images the chart uses are pinned by digest in
its default values, so `helm show values` of a verified chart names exactly the verified images.
