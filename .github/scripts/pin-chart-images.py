#!/usr/bin/env python3
"""Check or pin the release images in the chart's values.yaml.

check: every faststeer-playwright-server serverImage is tagged <playwright version>-<FastSteer version>, its
Playwright version is in versions.txt, and image.digest is empty.

pin: write the broker digest into image.digest and give every faststeer-playwright-server serverImage the tag
<playwright version>-<release version> and its digest, so that the packaged chart passes
security.requireImageDigests (values-release.yaml) without overrides.
"""

import argparse
import re
import sys
from pathlib import Path

DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
SERVER = re.compile(
    r"^(?P<lead>\s*(?:-\s+)?serverImage:\s*)(?P<repo>\S*/faststeer-playwright-server):(?P<tag>[^@\s]+)(?P<digest>@sha256:[0-9a-f]{64})?\s*$"
)
TAG = re.compile(r"^(?P<playwright>\d+\.\d+\.\d+)-(?P<faststeer>\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?)$")


def image_digest_line(lines):
    in_image = False
    found = []
    for index, line in enumerate(lines):
        if line.rstrip() == "image:":
            in_image = True
            continue
        if in_image and line and not line.startswith((" ", "\t")):
            in_image = False
        if in_image and re.match(r"^  digest:", line):
            found.append(index)
    if len(found) != 1:
        raise ValueError(f"expected one image.digest line, found {len(found)}")
    return found[0]


def server_lines(lines):
    out = []
    for index, line in enumerate(lines):
        if "faststeer-playwright-server" not in line:
            continue
        match = SERVER.match(line)
        if not match:
            raise ValueError(f"line {index + 1}: unexpected faststeer-playwright-server reference: {line.strip()}")
        out.append((index, match))
    if not out:
        raise ValueError("no faststeer-playwright-server serverImage in the values")
    return out


def check(lines, versions, faststeer_version):
    errors = []
    digest_line = lines[image_digest_line(lines)]
    if digest_line.split(":", 1)[1].strip() not in ('""', "''", ""):
        errors.append("image.digest must be empty in the repository; the release writes it")
    for index, match in server_lines(lines):
        tag = TAG.match(match.group("tag"))
        where = f"line {index + 1}"
        if not tag:
            errors.append(f"{where}: tag {match.group('tag')} is not <playwright version>-<FastSteer version>")
            continue
        if tag.group("faststeer") != faststeer_version:
            errors.append(f"{where}: tag {match.group('tag')} does not end in -{faststeer_version}")
        if tag.group("playwright") not in versions:
            errors.append(f"{where}: Playwright {tag.group('playwright')} is not in versions.txt")
        if match.group("digest"):
            errors.append(f"{where}: serverImage carries a digest; the release writes it")
    return errors


def read_server_digests(directory):
    digests = {}
    for path in sorted(Path(directory).glob("*.txt")):
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            playwright, digest = line.split()
            if not DIGEST.match(digest):
                raise ValueError(f"{path}: {digest} is not a sha256 digest")
            digests[playwright] = digest
    if not digests:
        raise ValueError(f"no digests in {directory}")
    return digests


def pin(lines, version, broker_digest, server_digests):
    if not DIGEST.match(broker_digest):
        raise ValueError(f"{broker_digest} is not a sha256 digest")
    out = list(lines)
    index = image_digest_line(out)
    out[index] = f"  digest: {broker_digest}"
    for index, match in server_lines(out):
        tag = TAG.match(match.group("tag"))
        playwright = tag.group("playwright") if tag else match.group("tag").split("-", 1)[0]
        digest = server_digests.get(playwright)
        if not digest:
            raise ValueError(f"no digest for faststeer-playwright-server {playwright}")
        out[index] = f"{match.group('lead')}{match.group('repo')}:{playwright}-{version}@{digest}"
    return out


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    c = sub.add_parser("check")
    c.add_argument("values", type=Path)
    c.add_argument("versions", type=Path)
    c.add_argument("faststeer_version")
    p = sub.add_parser("pin")
    p.add_argument("values", type=Path)
    p.add_argument("--version", required=True)
    p.add_argument("--broker-digest", required=True)
    p.add_argument("--server-digests", required=True, type=Path)
    args = parser.parse_args(argv[1:])
    lines = args.values.read_text(encoding="utf-8").splitlines()
    try:
        if args.command == "check":
            versions = set(args.versions.read_text(encoding="utf-8").split())
            errors = check(lines, versions, args.faststeer_version)
            for error in errors:
                print(f"{args.values}: {error}", file=sys.stderr)
            return 1 if errors else 0
        pinned = pin(lines, args.version, args.broker_digest, read_server_digests(args.server_digests))
        args.values.write_text("\n".join(pinned) + "\n", encoding="utf-8")
    except ValueError as err:
        print(f"{args.values}: {err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
