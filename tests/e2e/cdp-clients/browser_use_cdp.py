import asyncio
import json
import os
import sys
import urllib.error
import urllib.request

os.environ.setdefault("ANONYMIZED_TELEMETRY", "false")
os.environ.setdefault("BROWSER_USE_SETUP_LOGGING", "false")

from browser_use import Browser

failures = 0


def report(ok, name, detail=""):
    global failures
    if not ok:
        failures += 1
    suffix = f": {detail}" if detail else ""
    print(f"{'ok' if ok else 'not ok'} - {name}{suffix}", flush=True)


def api(method, path, body=None, token=None):
    base = os.environ["FASTSTEER_URL"].rstrip("/")
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(f"{base}{path}", data=data, method=method)
    request.add_header("Authorization", f"Bearer {token or os.environ['FASTSTEER_TOKEN']}")
    if data is not None:
        request.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(request, timeout=120) as response:
            raw = response.read()
            return response.status, json.loads(raw) if raw else None
    except urllib.error.HTTPError as err:
        return err.code, None


async def main():
    team = os.environ.get("FASTSTEER_TEAM", "web")
    status, created = api(
        "POST",
        "/api/v1/sessions",
        {"kind": "cdp", "team": team, "browser": "chromium", "ref": "e2e-browser-use", "wait": True, "waitSeconds": 90},
    )
    if status != 201:
        report(False, "browser-use: create a CDP session", f"status {status}")
        return
    session_id = created["session"]["id"]
    cdp_url = created["urls"]["cdpHttp"]
    browser = Browser(cdp_url=cdp_url)
    try:
        env = await browser.start()
        report(bool(env), "browser-use connects with the token in the cdp_url path")
        cdp = browser._cdp()
        answer = cdp("Runtime.evaluate", expression="6 * 7", returnByValue=True)
        report(answer["result"].get("value") == 42, "browser-use evaluates JavaScript in the remote browser")
        targets = cdp("Target.getTargets")
        report(isinstance(targets.get("targetInfos"), list), "browser-use lists targets through the broker")
        cdp("Page.navigate", url="about:blank")
        refused = False
        try:
            result = cdp("Page.navigate", url="file:///etc/passwd")
            refused = bool(result.get("errorText"))
        except Exception:
            refused = True
        report(refused, "browser-use is refused a file: URL by the broker")
    except Exception as err:
        report(False, "browser-use drives the remote browser", str(err).splitlines()[0] if str(err) else type(err).__name__)
    finally:
        try:
            await browser.stop()
        except Exception:
            pass
        status, _ = api("DELETE", f"/api/v1/sessions/{session_id}")
        report(status in (202, 204), "browser-use session ends on DELETE", f"status {status}")


asyncio.run(main())
sys.exit(1 if failures else 0)
