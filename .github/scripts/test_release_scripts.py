"""Tests of the release helper scripts: python3 -I -m unittest discover -s .github/scripts -p 'test_*.py'."""

import importlib.util
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load(name):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), HERE / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


pin = load("pin-chart-images")
quickstart = load("quickstart")
changelog = load("changelog-section")
browsers = load("browser-images")

VALUES = """image:
  repository: docker.io/franshub/faststeer
  tag: ""
  digest: ""
  pullPolicy: IfNotPresent

prepull:
  toolImage: docker.io/library/busybox:1.38.0-musl@sha256:{zero}

config:
  playwright:
    versions:
      - minor: "1.65"
        image: mcr.microsoft.com/playwright:v1.65.1-noble@sha256:{zero}
        serverImage: docker.io/franshub/faststeer-playwright-server:1.65.1-0.1.0
        runAsUser: 1001
  cdp:
    image: docker.io/chromedp/headless-shell:159.0.8154.59@sha256:{zero}
""".format(zero="0" * 64)

BROKER = "sha256:" + "a" * 64
SERVER = "sha256:" + "b" * 64


class PinChartImages(unittest.TestCase):
    def test_check_accepts_the_repository_values(self):
        self.assertEqual(pin.check(VALUES.splitlines(), {"1.65.1"}, "0.1.0"), [])

    def test_check_refuses_a_stale_faststeer_version_and_unknown_playwright(self):
        errors = pin.check(VALUES.splitlines(), {"1.64.1"}, "0.2.0")
        self.assertEqual(len(errors), 2)
        self.assertIn("does not end in -0.2.0", errors[0])
        self.assertIn("not in versions.txt", errors[1])

    def test_check_refuses_a_bare_playwright_tag(self):
        values = VALUES.replace("server:1.65.1-0.1.0", "server:1.65.1")
        errors = pin.check(values.splitlines(), {"1.65.1"}, "0.1.0")
        self.assertIn("is not <playwright version>-<FastSteer version>", errors[0])

    def test_pin_writes_both_digests_and_the_release_tag(self):
        out = "\n".join(pin.pin(VALUES.splitlines(), "0.1.0-rc.1", BROKER, {"1.65.1": SERVER}))
        self.assertIn(f"  digest: {BROKER}\n", out)
        self.assertIn(f"serverImage: docker.io/franshub/faststeer-playwright-server:1.65.1-0.1.0-rc.1@{SERVER}\n", out)
        self.assertIn("busybox:1.38.0-musl@sha256:", out)
        self.assertEqual(out.count("digest:"), 1)

    def test_pin_refuses_a_missing_server_digest(self):
        with self.assertRaises(ValueError):
            pin.pin(VALUES.splitlines(), "0.1.0", BROKER, {"1.64.1": SERVER})

    def test_pin_reads_digest_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "playwright-server-1.65.1.txt").write_text(f"1.65.1 {SERVER}\n", encoding="utf-8")
            self.assertEqual(pin.read_server_digests(tmp), {"1.65.1": SERVER})


GUIDE = """# Getting started

## What you need

```sh
echo not part of the trial
```

## Try it in kind

```yaml title="kind.yaml"
kind: Cluster
```

```sh
kind create cluster --config kind.yaml
helm install faststeer oci://ghcr.io/frans-hub-io/charts/faststeer --version 0.1.0 \\
  --namespace faststeer --create-namespace
helm install cilium cilium --repo https://helm.cilium.io --version 1.20.5
```

```text
FastSteer: output, not a command
```

## A real cluster

```sh
echo not part of the trial either
```
"""


class Quickstart(unittest.TestCase):
    def test_renders_the_section_only(self):
        script = quickstart.render(quickstart.blocks(quickstart.section_lines(GUIDE, "Try it in kind")))
        self.assertIn("cat > kind.yaml <<'FASTSTEER_QUICKSTART_EOF'\nkind: Cluster\nFASTSTEER_QUICKSTART_EOF", script)
        self.assertIn("kind create cluster --config kind.yaml", script)
        self.assertNotIn("not part of the trial", script)
        self.assertNotIn("output, not a command", script)

    def test_sets_the_chart_version_of_the_faststeer_install_only(self):
        lines = quickstart.section_lines(GUIDE, "Try it in kind")
        script = quickstart.render(quickstart.blocks(lines), "0.1.0-rc.1")
        self.assertIn("charts/faststeer --version 0.1.0-rc.1 \\", script)
        self.assertIn("--repo https://helm.cilium.io --version 1.20.5", script)

    def test_refuses_a_guide_without_a_chart_install(self):
        guide = GUIDE.replace("oci://", "https://")
        lines = quickstart.section_lines(guide, "Try it in kind")
        with self.assertRaises(ValueError):
            quickstart.render(quickstart.blocks(lines), "0.1.0-rc.1")

    def test_the_real_guide_renders(self):
        guide = HERE.parents[1] / "docs" / "getting-started.md"
        lines = quickstart.section_lines(guide.read_text(encoding="utf-8"), "Try it in kind")
        script = quickstart.render(quickstart.blocks(lines), "0.1.0-rc.1")
        self.assertIn("--version 0.1.0-rc.1", script)
        self.assertIn("node first.mjs", script)


class Changelog(unittest.TestCase):
    def test_section_between_headings(self):
        text = "# Changelog\n\n## [Unreleased]\n\n## [0.1.0] - 2026-12-19\n\nFirst.\n\n## [0.0.1]\n\nOld.\n"
        self.assertEqual(changelog.section(text, "0.1.0"), "First.")
        self.assertIsNone(changelog.section(text, "0.2.0"))


class FakeRegistry:
    TAGS = {
        "playwright": {"v1.65.1-noble": "0", "v1.65.2-noble": "1", "v1.66.0-noble": "2", "v1.65.9-jammy": "3"},
        "chromedp/headless-shell": {"159.0.8154.59": "0", "159.0.8154.100": "4", "161.0.1.1": "5", "stable": "4"},
    }

    def __init__(self, repo):
        self.name = repo.split("/", 1)[1]

    def tags(self):
        return list(self.TAGS[self.name])

    def digest(self, tag):
        return "sha256:" + self.TAGS[self.name][tag] * 64


class BrowserImages(unittest.TestCase):
    def test_names_the_stable_chrome_and_the_newest_patch(self):
        lines = browsers.proposals(VALUES, FakeRegistry)
        self.assertEqual(len(lines), 2)
        self.assertIn(f"`mcr.microsoft.com/playwright:v1.65.2-noble@sha256:{'1' * 64}`", lines[0])
        self.assertIn(f"`docker.io/chromedp/headless-shell:159.0.8154.100@sha256:{'4' * 64}`", lines[1])

    def test_current_images_need_nothing(self):
        text = VALUES.replace("v1.65.1-noble@sha256:" + "0" * 64, "v1.65.2-noble@sha256:" + "1" * 64)
        text = text.replace("159.0.8154.59@sha256:" + "0" * 64, "159.0.8154.100@sha256:" + "4" * 64)
        self.assertEqual(browsers.proposals(text, FakeRegistry), [])


if __name__ == "__main__":
    unittest.main()
