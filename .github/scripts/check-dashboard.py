import json
import pathlib
import re
import sys

root = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
dashboard_path = root / "deploy/grafana/faststeer-dashboard.json"
chart_copy = root / "deploy/helm/faststeer/dashboards/faststeer-dashboard.json"
metrics_rs = root / "crates/faststeer-core/src/metrics.rs"

errors = []


def fail(message):
    errors.append(message)


raw = dashboard_path.read_bytes()
dash = json.loads(raw)
if chart_copy.read_bytes() != raw:
    fail(f"{chart_copy.relative_to(root)} differs from {dashboard_path.relative_to(root)}")

known = set(re.findall(r'"(faststeer_[a-z_]+)"', metrics_rs.read_text()))
if not known:
    fail("no metric names found in metrics.rs")

variables = {v["name"]: v for v in dash.get("templating", {}).get("list", [])}
ds = variables.get("datasource")
if not ds or ds.get("type") != "datasource" or ds.get("query") != "prometheus":
    fail("the dashboard needs a Prometheus datasource variable named datasource")

ids = set()
used = set()
for panel in dash["panels"]:
    pid = panel.get("id")
    if pid in ids:
        fail(f"duplicate panel id {pid}")
    ids.add(pid)
    pos = panel["gridPos"]
    if pos["x"] < 0 or pos["x"] + pos["w"] > 24:
        fail(f"panel {panel['title']!r} is outside the 24-column grid")
    if panel["type"] == "row":
        continue
    if panel.get("datasource", {}).get("uid") != "${datasource}":
        fail(f"panel {panel['title']!r} does not use the datasource variable")
    if not panel.get("targets"):
        fail(f"panel {panel['title']!r} has no query")
    for t in panel.get("targets", []):
        if t.get("datasource", {}).get("uid") != "${datasource}":
            fail(f"a query of {panel['title']!r} does not use the datasource variable")
        for name in re.findall(r"faststeer_[a-z_]+", t["expr"]):
            base = re.sub(r"_(bucket|sum|count)$", "", name)
            used.add(base)
            if base not in known:
                fail(f"panel {panel['title']!r} uses {name}, which faststeer-core does not define")

for name in ("faststeer_sessions_active", "faststeer_queue_length", "faststeer_session_start_seconds",
             "faststeer_slots_in_use", "faststeer_egress_enforced", "faststeer_proxy_bytes_total",
             "faststeer_live_view_viewers", "faststeer_admission_refused_total"):
    if name not in used:
        fail(f"no panel shows {name}")

if errors:
    for e in errors:
        print(f"error: {e}", file=sys.stderr)
    sys.exit(1)
print(f"dashboard ok: {len(ids)} panels, {len(used)} of {len(known)} FastSteer metrics shown")
