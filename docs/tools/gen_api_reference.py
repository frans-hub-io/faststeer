import json
import sys

spec = json.load(open(sys.argv[1]))
schemas = spec["components"]["schemas"]
out = []


def esc(s):
    return (s or "").replace("|", "\\|").replace("\n", " ")


def ref_name(r):
    return r.rsplit("/", 1)[-1]


def type_of(s):
    if "$ref" in s:
        n = ref_name(s["$ref"])
        return f"[{n}](#{n.lower()})"
    if "oneOf" in s or "anyOf" in s:
        parts = [type_of(x) for x in s.get("oneOf", s.get("anyOf"))]
        parts = [p for p in parts if p != "null"]
        return " or ".join(parts) or "null"
    t = s.get("type")
    if isinstance(t, list):
        t = [x for x in t if x != "null"]
        t = t[0] if len(t) == 1 else "/".join(t)
    if t == "array":
        return f"array of {type_of(s.get('items', {}))}"
    if t == "object" and "additionalProperties" in s and "properties" not in s:
        return f"map of {type_of(s['additionalProperties'])}"
    if s.get("enum"):
        return "one of " + ", ".join(f"`{v}`" for v in s["enum"])
    return t or "any"


def props_table(s):
    req = set(s.get("required", []))
    rows = ["| Field | Type | Required | Description |", "|---|---|---|---|"]
    for k, v in s.get("properties", {}).items():
        desc = v.get("description") or ""
        if "oneOf" in v:
            for x in v["oneOf"]:
                desc = desc or x.get("description", "")
        rows.append(f"| `{k}` | {esc(type_of(v))} | {'yes' if k in req else 'no'} | {esc(desc)} |")
    return rows


out += [
    "---",
    "hide:",
    "  - navigation",
    "---",
    "",
    "# API reference",
    "",
    "Generated from `schemas/openapi.json` (OpenAPI 3.1, version "
    f"{spec['info']['version']}). A running broker serves the same description at `/api/openapi.json` and an "
    "interactive viewer at `/api/docs`.",
    "",
    "Errors share one body, [ApiErrorBody](#apierrorbody). The [error codes](errors.md) page lists the codes.",
    "",
    "## Authentication",
    "",
]
for n, s in spec["components"].get("securitySchemes", {}).items():
    where = f"header `{s['name']}`" if s["type"] == "apiKey" else "`Authorization: Bearer`"
    out.append(f"- `{n}`: {where}. {s.get('description', '')}.")
out += ["", "## Endpoints", ""]
for path, ops in spec["paths"].items():
    for method, op in ops.items():
        out += [f"### `{method.upper()} {path}`", ""]
        if op.get("description"):
            out += [op["description"], ""]
        sec = op.get("security")
        if sec is not None:
            names = ", ".join(f"`{k}`" for s in sec for k in s) or "none (public)"
            out += [f"Authentication: {names}.", ""]
        params = op.get("parameters", [])
        if params:
            out += ["| Parameter | In | Type | Required | Description |", "|---|---|---|---|---|"]
            for p in params:
                out.append(
                    f"| `{p['name']}` | {p['in']} | {esc(type_of(p.get('schema', {})))} | "
                    f"{'yes' if p.get('required') else 'no'} | {esc(p.get('description'))} |"
                )
            out.append("")
        rb = op.get("requestBody")
        if rb:
            for ct, c in rb.get("content", {}).items():
                out.append(f"Request body (`{ct}`): {type_of(c.get('schema', {}))}. {rb.get('description', '')}")
            out.append("")
        out += ["| Status | Meaning | Body |", "|---|---|---|"]
        for code, r in op.get("responses", {}).items():
            bodies = ", ".join(
                f"{type_of(c.get('schema', {}))}" for c in r.get("content", {}).values()
            )
            out.append(f"| {code} | {esc(r.get('description'))} | {bodies} |")
        out.append("")
out += ["## Schemas", ""]
for n, s in schemas.items():
    out += [f"### {n}", ""]
    if s.get("description"):
        out += [s["description"], ""]
    if s.get("properties"):
        out += props_table(s) + [""]
    elif "enum" in s:
        out += ["Values: " + ", ".join(f"`{v}`" for v in s["enum"]) + ".", ""]
    elif "oneOf" in s:
        out += ["One of: " + ", ".join(type_of(x) for x in s["oneOf"]) + ".", ""]
print("\n".join(out))
