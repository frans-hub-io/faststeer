#!/usr/bin/env python3
"""Compare the browser images of the chart's values.yaml with their registries.

The CDP image is compared with the stable tag of its repository, a Playwright image with the newest patch release of
its minor version and with the present digest of its tag. Prints one Markdown line for every image that has a newer
build, and nothing when all are current.
"""

import json
import re
import sys
import urllib.parse
import urllib.request
from pathlib import Path

ACCEPT = "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json"
DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
IMAGE = re.compile(r"^\s*(?:-\s+)?image:\s*(?P<repo>[^\s:@]+):(?P<tag>[^\s:@]+)@(?P<digest>sha256:[0-9a-f]{64})\s*$")
CHROME = re.compile(r"^\d+\.\d+\.\d+\.\d+$")
PLAYWRIGHT = re.compile(r"^v(\d+)\.(\d+)\.(\d+)(-[a-z]+)$")
NEWEST_TAGS = 60


class Registry:
    def __init__(self, repo):
        host, self.name = repo.split("/", 1)
        self.headers = {"Accept": ACCEPT}
        self.base = f"https://{host}"
        if host == "docker.io":
            self.base = "https://registry-1.docker.io"
            query = urllib.parse.urlencode(
                {"service": "registry.docker.io", "scope": f"repository:{self.name}:pull"}
            )
            with urllib.request.urlopen(f"https://auth.docker.io/token?{query}", timeout=30) as r:
                self.headers["Authorization"] = f"Bearer {json.load(r)['token']}"

    def request(self, url, method="GET"):
        return urllib.request.urlopen(urllib.request.Request(url, headers=self.headers, method=method), timeout=30)

    def digest(self, tag):
        with self.request(f"{self.base}/v2/{self.name}/manifests/{tag}", "HEAD") as r:
            digest = r.headers.get("Docker-Content-Digest", "")
        if not DIGEST.match(digest):
            raise ValueError(f"{self.name}:{tag}: the registry gave no digest")
        return digest

    def tags(self):
        url = f"{self.base}/v2/{self.name}/tags/list?n=1000"
        found = []
        for _ in range(50):
            with self.request(url) as r:
                found += json.load(r).get("tags") or []
                link = re.match(r"<([^>]+)>", r.headers.get("Link") or "")
            if not link:
                return found
            url = urllib.parse.urljoin(self.base, link.group(1))
            if not url.startswith(f"{self.base}/"):
                raise ValueError(f"{self.name}: the tag list continues on another host")
        raise ValueError(f"{self.name}: too many tags")


def numbers(text):
    return [int(n) for n in re.findall(r"\d+", text)]


def newest_chrome(registry):
    stable = registry.digest("stable")
    versions = sorted(filter(CHROME.match, registry.tags()), key=numbers, reverse=True)
    for tag in versions[:NEWEST_TAGS]:
        if registry.digest(tag) == stable:
            return tag, stable
    raise ValueError(f"{registry.name}: no version tag has the digest of stable")


def newest_playwright(registry, tag):
    current = PLAYWRIGHT.match(tag)
    same = [
        t
        for t in registry.tags()
        if (m := PLAYWRIGHT.match(t)) and m.group(1, 2, 4) == current.group(1, 2, 4)
    ]
    newest = max([*same, tag], key=numbers)
    return newest, registry.digest(newest)


def proposals(text, registry=Registry):
    out = []
    for line in text.splitlines():
        m = IMAGE.match(line)
        if not m:
            continue
        if PLAYWRIGHT.match(m["tag"]):
            tag, digest = newest_playwright(registry(m["repo"]), m["tag"])
        elif CHROME.match(m["tag"]):
            tag, digest = newest_chrome(registry(m["repo"]))
        else:
            raise ValueError(f"unexpected browser image tag: {m['tag']}")
        if (tag, digest) == (m["tag"], m["digest"]) or numbers(tag) < numbers(m["tag"]):
            continue
        out.append(f"- `{m['repo']}:{m['tag']}@{m['digest']}` → `{m['repo']}:{tag}@{digest}`")
    return out


def main():
    lines = proposals(Path(sys.argv[1]).read_text(encoding="utf-8"))
    if lines:
        print("\n".join(lines))


if __name__ == "__main__":
    main()
