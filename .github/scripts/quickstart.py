#!/usr/bin/env python3
"""Turn one section of a Markdown guide into a bash script.

Fenced `sh` and `bash` blocks are copied in order. A fenced block with `title="NAME"` is written to the file NAME at
that point of the script. Other blocks are documentation only. With --chart-version, the `--version` of every command
that installs the FastSteer chart is replaced, so a release candidate can be checked with the published guide.
"""

import argparse
import re
import shlex
import sys
from pathlib import Path

FENCE = re.compile(r"^(?P<fence>`{3,})(?P<info>.*)$")
TITLE = re.compile(r'title="(?P<title>[^"]+)"')
SHELL = {"sh", "bash", "shell"}
DELIMITER = "FASTSTEER_QUICKSTART_EOF"


def section_lines(text, heading):
    lines = text.splitlines()
    start = None
    for index, line in enumerate(lines):
        if line.strip() == f"## {heading}":
            start = index + 1
            break
    if start is None:
        raise ValueError(f"no section '## {heading}'")
    body = []
    for line in lines[start:]:
        if line.startswith("## "):
            break
        body.append(line)
    return body


def blocks(lines):
    out = []
    current = None
    for line in lines:
        if current is None:
            match = FENCE.match(line)
            if match:
                info = match.group("info").strip()
                language = info.split()[0] if info else ""
                language = language.lstrip("{").lstrip(".")
                title = TITLE.search(info)
                current = {
                    "fence": match.group("fence"),
                    "language": language,
                    "title": title.group("title") if title else None,
                    "body": [],
                }
            continue
        if line.strip() == current["fence"]:
            out.append(current)
            current = None
            continue
        current["body"].append(line)
    if current is not None:
        raise ValueError("unterminated code block")
    return out


def logical_commands(body):
    commands = []
    pending = []
    for line in body:
        pending.append(line)
        if not line.rstrip().endswith("\\"):
            commands.append(pending)
            pending = []
    if pending:
        commands.append(pending)
    return commands


def set_chart_version(body, version):
    changed = 0
    out = []
    for command in logical_commands(body):
        joined = " ".join(command)
        if "oci://" in joined and "/faststeer" in joined:
            replaced = []
            for line in command:
                new, count = re.subn(r"--version\s+\S+", f"--version {version}", line)
                changed += count
                replaced.append(new)
            command = replaced
        out.extend(command)
    return out, changed


def render(blocks_, chart_version=None):
    script = ["#!/usr/bin/env bash", "set -euo pipefail", ""]
    replaced = 0
    used = 0
    for block in blocks_:
        body = block["body"]
        if block["title"]:
            if any(line.strip() == DELIMITER for line in body):
                raise ValueError(f"{block['title']} contains the here-document delimiter")
            script.append(f"cat > {shlex.quote(block['title'])} <<'{DELIMITER}'")
            script.extend(body)
            script.append(DELIMITER)
            script.append("")
            used += 1
            continue
        if block["language"] not in SHELL:
            continue
        if chart_version:
            body, count = set_chart_version(body, chart_version)
            replaced += count
        script.extend(body)
        script.append("")
        used += 1
    if used == 0:
        raise ValueError("the section has no shell or titled code blocks")
    if chart_version and replaced == 0:
        raise ValueError("no command installs the FastSteer chart with --version")
    return "\n".join(script)


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("guide", type=Path)
    parser.add_argument("--section", default="Try it in kind")
    parser.add_argument("--chart-version")
    parser.add_argument("--chart", help="the OCI reference the guide must install, for example oci://ghcr.io/o/charts/faststeer")
    args = parser.parse_args(argv[1:])
    text = args.guide.read_text(encoding="utf-8")
    try:
        lines = section_lines(text, args.section)
        if args.chart and args.chart not in "\n".join(lines):
            raise ValueError(f"the guide does not install {args.chart}")
        print(render(blocks(lines), args.chart_version))
    except ValueError as err:
        print(f"{args.guide}: {err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
