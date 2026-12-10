#!/usr/bin/env python3
"""
backend-atlas / build.py

Merges <dir>/scan.json (auto model from scan.py) with <dir>/atlas.json (the
curated overlay: infra, clients, ingress path, descriptions, curated flows),
validates every reference, and renders <dir>/index.html — a single
self-contained page (no server, works offline from file://).

Usage:
  python build.py <dir> [--open] [--check] [--out FILE] [--no-local-links]
  python build.py <dir> --list nodes|flows|edges|tiers|segments [--filter TEXT]

Merge rules (summary — full reference in references/atlas-format.md):
  project/settings     overlay wins
  tiers                merged by id; new tiers appended (or placed with "after")
  nodes / edges        merged by id (overlay fields win, lists replace);
                       {"hidden": true} removes, {"replacedBy": "<id>"} rewires
                       every reference to another node
  segments             overlay replaces by key (e.g. "ingress", "ingress@staging")
  flows                matched by "id" or "endpoint": "METHOD /path"; fields win;
                       "steps" replaces the trace, "annotate" edits matching steps,
                       new ids add flows (jobs, webhooks, deploys ...)
  concepts             extends the built-in Learn glossary
"""
from __future__ import annotations

import argparse
import copy
import difflib
import json
import sys
import time
import webbrowser
from pathlib import Path

HERE = Path(__file__).resolve().parent
SKILL_ROOT = HERE.parent
sys.path.insert(0, str(HERE))
try:
    from scan import redact  # noqa: E402
except Exception:  # pragma: no cover
    def redact(s):
        return s

VERSION = "1.0.0"
KNOWN_KINDS = {
    "user", "browser", "desktop", "mobile", "client", "partner", "service-client",
    "dns", "cdn", "waf", "api-gateway", "firewall", "vpc", "subnet", "nat", "load-balancer", "reverse-proxy",
    "vm", "container", "cluster", "function", "paas", "process", "process-manager",
    "app", "middleware", "router", "guard", "service", "module", "repository", "websocket",
    "worker", "job", "scheduler", "queue", "database", "replica", "nosql", "vector", "cache", "storage", "search",
    "external", "llm", "email", "sms", "payment", "auth-provider", "kms", "secrets", "monitoring", "analytics",
    "repo", "ci", "registry", "iac", "group", "other",
}
STEP_KINDS = {"request", "call", "return", "query", "internal", "async", "response", "error"}


class BuildError(Exception):
    pass


def load_json(path: Path, required=False):
    if not path.exists():
        if required:
            raise BuildError("missing %s" % path)
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        lines = path.read_text(encoding="utf-8").splitlines()
        ctx = lines[exc.lineno - 1] if 0 < exc.lineno <= len(lines) else ""
        raise BuildError("%s is not valid JSON: %s (line %d, col %d)\n    %s" % (path.name, exc.msg, exc.lineno, exc.colno, ctx.strip()[:160]))


def deep_merge(base, over):
    """dicts merge recursively; everything else (lists included) is replaced."""
    if isinstance(base, dict) and isinstance(over, dict):
        out = dict(base)
        for k, v in over.items():
            out[k] = deep_merge(base.get(k), v) if k in base else copy.deepcopy(v)
        return out
    return copy.deepcopy(over)


def redact_walk(obj, path, notes):
    if isinstance(obj, str):
        r = redact(obj)
        if r != obj:
            notes.append(path)
        return r
    if isinstance(obj, list):
        return [redact_walk(x, "%s[%d]" % (path, i), notes) for i, x in enumerate(obj)]
    if isinstance(obj, dict):
        return {k: redact_walk(v, "%s.%s" % (path, k) if path else k, notes) for k, v in obj.items()}
    return obj


def merge(scan, overlay, warnings, errors):
    model = copy.deepcopy((scan or {}).get("model") or {"tiers": [], "nodes": [], "edges": [], "flows": [], "entities": [], "segments": {}})
    ov = overlay or {}
    sproj = (scan or {}).get("project") or {}
    sscan = (scan or {}).get("scanner") or {}

    project = {
        "name": sproj.get("name") or "Backend",
        "stack": sproj.get("frameworks") or [],
        "database": sproj.get("database"),
        "languages": sproj.get("languages") or {},
    }
    project = deep_merge(project, ov.get("project") or {})

    # ---- tiers -------------------------------------------------------------
    tiers = model.get("tiers") or []
    tindex = {t["id"]: i for i, t in enumerate(tiers)}
    for t in ov.get("tiers") or []:
        if "id" not in t:
            errors.append("tier without id: %s" % json.dumps(t)[:80])
            continue
        if t["id"] in tindex:
            tiers[tindex[t["id"]]] = deep_merge(tiers[tindex[t["id"]]], t)
        else:
            pos = len(tiers)
            if t.get("after") in tindex:
                pos = tindex[t["after"]] + 1
            tiers.insert(pos, copy.deepcopy(t))
            tindex = {x["id"]: i for i, x in enumerate(tiers)}
    if ov.get("tierOrder"):
        order = {tid: i for i, tid in enumerate(ov["tierOrder"])}
        tiers.sort(key=lambda t: order.get(t["id"], 1000 + tindex.get(t["id"], 0)))
    tiers = [t for t in tiers if not t.get("hidden")]

    # ---- nodes ---------------------------------------------------------------
    nodes = {n["id"]: n for n in model.get("nodes") or []}
    replaced = {}
    for n in ov.get("nodes") or []:
        nid = n.get("id")
        if not nid:
            errors.append("node without id: %s" % json.dumps(n)[:80])
            continue
        if n.get("replacedBy"):
            replaced[nid] = n["replacedBy"]
            nodes.pop(nid, None)
            continue
        if n.get("hidden"):
            replaced[nid] = None
            nodes.pop(nid, None)
            continue
        if nid in nodes:
            merged = deep_merge(nodes[nid], n)
            merged["curated"] = True
            nodes[nid] = merged
        else:
            nn = copy.deepcopy(n)
            nn.setdefault("source", "atlas")
            nn["curated"] = True
            nodes[nid] = nn

    def resolve_id(x):
        seen = 0
        while x in replaced and seen < 10:
            x = replaced[x]
            seen += 1
            if x is None:
                return None
        return x

    # ---- edges -----------------------------------------------------------------
    edges = {}
    for e in model.get("edges") or []:
        edges[e.get("id") or "%s->%s" % (e["from"], e["to"])] = e
    for e in ov.get("edges") or []:
        if "from" not in e or "to" not in e:
            if e.get("id") in edges and e.get("hidden"):
                edges.pop(e["id"], None)
                continue
            if e.get("id") in edges:
                edges[e["id"]] = deep_merge(edges[e["id"]], e)
                continue
            errors.append("edge needs from/to: %s" % json.dumps(e)[:100])
            continue
        eid = e.get("id") or "%s->%s" % (e["from"], e["to"])
        if e.get("hidden"):
            edges.pop(eid, None)
            continue
        if eid in edges:
            edges[eid] = deep_merge(edges[eid], e)
            edges[eid]["curated"] = True
        else:
            ne = copy.deepcopy(e)
            ne["id"] = eid
            ne.setdefault("source", "atlas")
            ne["curated"] = True
            edges[eid] = ne

    # ---- segments --------------------------------------------------------------------
    segments = model.get("segments") or {}
    for k, v in (ov.get("segments") or {}).items():
        segments[k] = copy.deepcopy(v)

    # ---- flows ------------------------------------------------------------------------
    flows = {f["id"]: f for f in model.get("flows") or []}
    by_endpoint = {}
    for f in flows.values():
        if f.get("method") and f.get("path"):
            by_endpoint["%s %s" % (f["method"].upper(), f["path"])] = f["id"]
            by_endpoint.setdefault("%s %s" % (f["method"].upper(), f["path"].rstrip("/") or "/"), f["id"])
    for f in ov.get("flows") or []:
        fid = f.get("id")
        if not fid and f.get("endpoint"):
            ep = " ".join(f["endpoint"].split())
            meth, _, path = ep.partition(" ")
            fid = by_endpoint.get("%s %s" % (meth.upper(), path)) or by_endpoint.get("%s %s" % (meth.upper(), path.rstrip("/") or "/"))
            if not fid:
                close = difflib.get_close_matches(ep, list(by_endpoint), n=3)
                errors.append("flow endpoint %r not found%s" % (ep, (" — did you mean: " + ", ".join(close)) if close else ""))
                continue
        if not fid:
            errors.append("flow needs an id or endpoint: %s" % json.dumps(f)[:100])
            continue
        if f.get("hidden"):
            flows.pop(fid, None)
            continue
        annotate = f.get("annotate")
        body = {k: v for k, v in f.items() if k not in ("annotate", "endpoint", "replaceResponses")}
        if fid in flows and "responses" in body and not f.get("replaceResponses"):
            base = copy.deepcopy(flows[fid].get("responses") or [])
            for r in body["responses"]:
                target = None
                same = [b for b in base if b.get("status") == r.get("status")]
                if len(same) == 1:
                    target = same[0]  # only one response with this status: merge regardless of wording
                for b in same if target is None else []:
                    rd, bd = str(r.get("description") or "").lower(), str(b.get("description") or "").lower()
                    if not rd or not bd or rd in bd or bd in rd:
                        target = b
                        break
                if target is not None:
                    target.update(copy.deepcopy(r))
                else:
                    base.append(copy.deepcopy(r))
            base.sort(key=lambda x: (x.get("status", 0) >= 400, x.get("status", 0)))
            body["responses"] = base
        if fid in flows:
            merged = deep_merge(flows[fid], body)
        else:
            merged = copy.deepcopy(body)
            merged.setdefault("kind", "api" if merged.get("method") else "other")
            merged.setdefault("source", "atlas")
            merged.setdefault("steps", [])
        merged["id"] = fid
        merged["curated"] = True
        if merged.get("ingress"):
            for st in merged.get("steps") or []:
                if st.get("use") == "ingress":
                    st["use"] = merged["ingress"]
        if annotate:
            for a in annotate:
                match = a.get("match") or {}
                hits = 0
                for st in merged.get("steps") or []:
                    if "use" in st:
                        continue
                    ok = True
                    for key, want in match.items():
                        have = st.get(key)
                        if key == "label":
                            ok = ok and isinstance(have, str) and str(want).lower() in have.lower()
                        else:
                            ok = ok and have == want
                    if ok:
                        st.update(copy.deepcopy(a.get("set") or {}))
                        st["curated"] = True
                        hits += 1
                        if not a.get("all"):
                            break
                if not hits:
                    warnings.append("flow %s: annotate matched no step: %s" % (fid, json.dumps(match)[:100]))
        flows[fid] = merged

    # ---- rewire replaced/hidden nodes everywhere ------------------------------------
    def rewire_steps(steps, where):
        out = []
        dropped = 0
        for st in steps or []:
            if "use" in st:
                out.append(st)
                continue
            a, b = resolve_id(st.get("from")), resolve_id(st.get("to"))
            if a is None or b is None:
                dropped += 1
                continue
            st = dict(st, **{"from": a, "to": b})
            out.append(st)
        if dropped:
            warnings.append("%s: dropped %d step(s) touching hidden nodes" % (where, dropped))
        return out

    for k in list(segments):
        segments[k] = rewire_steps(segments[k], "segment %s" % k)
    for f in flows.values():
        f["steps"] = rewire_steps(f.get("steps"), "flow %s" % f["id"]) if replaced else f.get("steps") or []
        for r in f.get("responses") or []:
            if r.get("failsAt"):
                r["failsAt"] = resolve_id(r["failsAt"])
        if f.get("router"):
            f["router"] = resolve_id(f["router"])
        f["external"] = [x for x in (resolve_id(e) for e in f.get("external") or []) if x]
    new_edges = {}
    for e in edges.values():
        a, b = resolve_id(e["from"]), resolve_id(e["to"])
        if a is None or b is None or a == b:
            continue
        e = dict(e, **{"from": a, "to": b})
        key = "%s->%s" % (a, b) if e.get("source") == "scan" else e["id"]
        if key in new_edges:
            prev = new_edges[key]
            prev["flows"] = prev.get("flows", 0) + e.get("flows", 0)
            if e.get("curated"):
                new_edges[key] = deep_merge(prev, e)
        else:
            new_edges[key] = e
    edges = new_edges

    # ---- validation ------------------------------------------------------------------------
    tier_ids = {t["id"] for t in tiers}
    node_ids = set(nodes)

    def suggest(x):
        c = difflib.get_close_matches(x, list(node_ids), n=3)
        return (" — did you mean: " + ", ".join(c)) if c else ""

    for n in nodes.values():
        if n.get("tier") not in tier_ids:
            warnings.append("node %s: unknown tier %r → shown under 'Other'" % (n["id"], n.get("tier")))
            n["tier"] = "other"
        if n.get("kind") and n["kind"] not in KNOWN_KINDS:
            warnings.append("node %s: unknown kind %r (generic icon used)" % (n["id"], n["kind"]))
        for e in n.get("env") or []:
            if ov.get("environments") and e not in {x.get("id") for x in ov["environments"]}:
                warnings.append("node %s: env %r is not declared in environments" % (n["id"], e))
    if any(n.get("tier") == "other" for n in nodes.values()) and "other" not in tier_ids:
        tiers.append({"id": "other", "label": "Other"})
    zone_ids = {z.get("id") for z in ov.get("zones") or []}
    for t in tiers:
        if t.get("zone") and t["zone"] not in zone_ids:
            warnings.append("tier %s: zone %r is not declared in zones (label falls back to the id)" % (t["id"], t["zone"]))
    group_ids = {g.get("id") for g in ov.get("groups") or []}
    for n in nodes.values():
        if n.get("group") and n["group"] not in group_ids:
            warnings.append("node %s: group %r is not declared in groups (label falls back to the id)" % (n["id"], n["group"]))
    for e in edges.values():
        for side in ("from", "to"):
            if e[side] not in node_ids:
                errors.append("edge %s: unknown node %r%s" % (e["id"], e[side], suggest(e[side])))

    def check_steps(steps, where):
        for i, st in enumerate(steps or []):
            if "use" in st:
                if st["use"] not in segments and not any(k.startswith(st["use"] + "@") for k in segments):
                    errors.append("%s step %d: unknown segment %r" % (where, i, st["use"]))
                continue
            for side in ("from", "to"):
                if st.get(side) not in node_ids:
                    errors.append("%s step %d: unknown node %r%s" % (where, i, st.get(side), suggest(str(st.get(side)))))
            if st.get("kind") and st["kind"] not in STEP_KINDS:
                errors.append("%s step %d: unknown kind %r (use one of %s)" % (where, i, st["kind"], ", ".join(sorted(STEP_KINDS))))

    for k, seg in segments.items():
        check_steps(seg, "segment %s" % k)
    for f in flows.values():
        check_steps(f.get("steps"), "flow %s" % f["id"])
        for r in f.get("responses") or []:
            if r.get("failsAt") and r["failsAt"] not in node_ids:
                errors.append("flow %s response %s: unknown failsAt node %r%s" % (f["id"], r.get("status"), r["failsAt"], suggest(r["failsAt"])))
    for fid in ov.get("featured") or []:
        fid2 = fid if fid in flows else by_endpoint.get(" ".join(str(fid).split()).upper().split(" ", 1)[0] + " " + str(fid).split(" ", 1)[-1] if " " in str(fid) else "", "")
        if fid not in flows and not fid2:
            errors.append("featured flow %r not found" % fid)

    featured = []
    for fid in ov.get("featured") or []:
        if fid in flows:
            featured.append(fid)
        elif " " in str(fid):
            meth, _, path = str(fid).partition(" ")
            x = by_endpoint.get("%s %s" % (meth.upper(), path.strip()))
            if x:
                featured.append(x)

    data = {
        "version": 1,
        "meta": {
            "generatedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "scannedAt": sscan.get("generatedAt"),
            "scanner": sscan.get("version"),
            "builder": VERSION,
            "repoRoot": sscan.get("repoRoot"),
        },
        "project": project,
        "settings": ov.get("settings") or {},
        "environments": ov.get("environments") or [],
        "tiers": tiers,
        "nodes": list(nodes.values()),
        "edges": list(edges.values()),
        "segments": segments,
        "flows": list(flows.values()),
        "featured": featured,
        "zones": ov.get("zones") or [],
        "groups": ov.get("groups") or [],
        "entities": model.get("entities") or [],
        "layout": ov.get("layout") or {},
        "notes": ov.get("notes") or [],
    }
    return data


def render(data, concepts, template: str) -> str:
    def js(obj):
        return json.dumps(obj, ensure_ascii=False, separators=(",", ":")).replace("</", "<\\/").replace("<!--", "<\\!--")
    if "__ATLAS_DATA__" not in template or "__ATLAS_CONCEPTS__" not in template:
        raise BuildError("viewer template is missing its data placeholders")
    title = (data.get("project") or {}).get("name") or "Backend"
    html = template.replace("__ATLAS_DATA__", js(data)).replace("__ATLAS_CONCEPTS__", js(concepts))
    return html.replace("<title>Backend Atlas</title>", "<title>%s · Backend Atlas</title>" % _esc(title))


def _esc(s):
    return str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def listing(data, what, flt):
    flt = (flt or "").lower()
    if what == "nodes":
        rows = sorted(data["nodes"], key=lambda n: (n.get("tier", ""), -(n.get("flowCount") or 0), n["id"]))
        for n in rows:
            line = "%-42s %-14s %-10s %4s  %s" % (n["id"], n.get("kind", ""), n.get("tier", ""), n.get("flowCount", "") or "", n.get("label", ""))
            if not flt or flt in line.lower():
                print(line)
    elif what == "flows":
        for f in data["flows"]:
            line = "%-58s %-7s %-55s %3d steps%s" % (f["id"], f.get("method", f.get("kind", "")), f.get("path", f.get("title", ""))[:55],
                                                    len(f.get("steps") or []), "  [curated]" if f.get("curated") else "")
            if not flt or flt in line.lower():
                print(line)
    elif what == "edges":
        for e in data["edges"]:
            line = "%-40s → %-40s %-6s %s" % (e["from"], e["to"], e.get("kind", ""), e.get("label", ""))
            if not flt or flt in line.lower():
                print(line)
    elif what == "tiers":
        for t in data["tiers"]:
            cnt = sum(1 for n in data["nodes"] if n.get("tier") == t["id"])
            print("%-12s %-26s %3d nodes%s" % (t["id"], t.get("label", ""), cnt, "  (collapsed)" if t.get("collapsed") else ""))
    elif what == "segments":
        for k, seg in data["segments"].items():
            print("%s:" % k)
            for st in seg:
                print("   %-28s → %-28s %-8s %s" % (st.get("from"), st.get("to"), st.get("kind"), st.get("label", "")))


def show(data, scan, key):
    """Print one flow (id or 'METHOD /path') or one node in detail — what you need to write annotate/roles."""
    flows = {f["id"]: f for f in data["flows"]}
    by_ep = {"%s %s" % (f.get("method", ""), f.get("path", "")): f["id"] for f in data["flows"] if f.get("method")}
    k = " ".join(str(key).split())
    if " " in k:
        meth, _, path = k.partition(" ")
        k = by_ep.get("%s %s" % (meth.upper(), path), k)
    if k in flows:
        f = flows[k]
        print("%s  %s %s  [%s]%s" % (f["id"], f.get("method", f.get("kind", "")), f.get("path", f.get("title", "")),
                                    f.get("group", ""), "  curated" if f.get("curated") else ""))
        if f.get("summary"):
            print("  summary: " + f["summary"][:300])
        if f.get("auth"):
            print("  auth:    " + ", ".join(f["auth"]))
        print("  steps:")
        for i, st in enumerate(f.get("steps") or []):
            if "use" in st:
                print("   %3d  use segment %r" % (i, st["use"]))
                continue
            tb = st.get("tables") or {}
            extra = ""
            if tb.get("read") or tb.get("write"):
                extra = "  [r: %s | w: %s]" % (", ".join(tb.get("read") or []), ", ".join(tb.get("write") or []))
            print("   %3d  %-8s %-8s %-34s -> %-34s %s%s%s" % (i, st.get("phase", ""), st.get("kind", ""), st.get("from"), st.get("to"),
                                                       st.get("label", ""), "  (minor)" if st.get("minor") else "", extra))
        print("  responses:")
        for r in f.get("responses") or []:
            print("   %s %s%s%s" % (r.get("status"), r.get("description", ""), ("  at " + r["failsAt"]) if r.get("failsAt") else "",
                                    ("  when: " + r["when"]) if r.get("when") else ""))
        return 0
    nodes = {n["id"]: n for n in data["nodes"]}
    if k in nodes:
        n = nodes[k]
        print("%s  %s  (%s, tier %s, %s flows)" % (n["id"], n.get("label", ""), n.get("kind", ""), n.get("tier", ""), n.get("flowCount", 0)))
        for field in ("sub", "summary", "role", "confidence", "env"):
            if n.get(field):
                print("  %-10s %s" % (field + ":", n[field] if not isinstance(n[field], list) else ", ".join(n[field])))
        for f in n.get("facts") or []:
            print("  fact:      %s = %s" % (f.get("label"), f.get("value")))
        for r in n.get("refs") or []:
            print("  ref:       %s:%s" % (r.get("path"), r.get("line", 1)))
        ins = [e["from"] for e in data["edges"] if e["to"] == k]
        outs = [e["to"] for e in data["edges"] if e["from"] == k]
        if ins:
            print("  from:      " + ", ".join(ins[:20]) + (" …" if len(ins) > 20 else ""))
        if outs:
            print("  to:        " + ", ".join(outs[:20]) + (" …" if len(outs) > 20 else ""))
        return 0
    close = difflib.get_close_matches(k, list(flows) + list(nodes) + list(by_ep), n=5)
    print("not found: %r%s" % (key, (" — did you mean: " + ", ".join(close)) if close else ""))
    return 1


def list_evidence(scan):
    inv = (scan or {}).get("inventory") or {}
    for e in inv.get("infra") or []:
        print("## %s — %s" % (e.get("file"), e.get("summary")))
        for h in e.get("hints") or []:
            print("   - " + h)
        facts = e.get("facts") or {}
        if facts:
            print("   facts: " + json.dumps(facts, ensure_ascii=False)[:1200])
    ext = inv.get("external") or []
    if ext:
        print("## external services seen in code: " + ", ".join("%s (%s)" % (x["label"], x["id"]) for x in ext))
    env = inv.get("envVars") or []
    if env:
        print("## env var names (%d): %s" % (len(env), ", ".join(v["name"] for v in env)))
    docs = inv.get("docs") or []
    if docs:
        print("## docs: " + ", ".join(d["file"] for d in docs[:30]))


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    ap = argparse.ArgumentParser(description="backend-atlas builder")
    ap.add_argument("dir", nargs="?", default=".atlas", help="atlas directory containing scan.json and atlas.json")
    ap.add_argument("--out", default=None, help="output html (default <dir>/index.html)")
    ap.add_argument("--open", action="store_true", help="open the result in the default browser")
    ap.add_argument("--check", action="store_true", help="validate only, do not write html")
    ap.add_argument("--list", choices=["nodes", "flows", "edges", "tiers", "segments", "evidence"], help="print a listing to help author atlas.json")
    ap.add_argument("--show", default=None, help="print one flow (id or \"METHOD /path\") or node id in detail")
    ap.add_argument("--filter", default="", help="substring filter for --list")
    ap.add_argument("--no-local-links", action="store_true", help="omit the absolute repo path (disables open-in-editor links)")
    ap.add_argument("--source-url", default=None, help="link code references to a web repo instead of a local editor, e.g. https://github.com/org/repo/blob/<sha>")
    ap.add_argument("--template", default=str(SKILL_ROOT / "assets" / "viewer.html"))
    args = ap.parse_args(argv)

    d = Path(args.dir).resolve()
    warnings, errors = [], []
    try:
        scan = load_json(d / "scan.json")
        overlay = load_json(d / "atlas.json")
        if scan is None and overlay is None:
            raise BuildError("no scan.json or atlas.json in %s — run scan.py first" % d)
        if overlay is not None:
            notes = []
            overlay = redact_walk(overlay, "", notes)
            for n in notes[:10]:
                warnings.append("redacted a public IP / account id / token-like value in atlas.json at %s" % n)
        data = merge(scan, overlay, warnings, errors)
        if args.no_local_links:
            data["meta"]["repoRoot"] = None
        if args.source_url:
            data["meta"]["sourceUrl"] = args.source_url.rstrip("/")
            data["meta"]["repoRoot"] = None
        if args.list == "evidence":
            list_evidence(scan)
            return 0
        if args.list:
            listing(data, args.list, args.filter)
            return 0
        if args.show:
            return show(data, scan, args.show)
        concepts = load_json(SKILL_ROOT / "assets" / "concepts.json") or {"concepts": {}, "categories": [], "kindToConcept": {}}
        if overlay and overlay.get("concepts"):
            concepts = copy.deepcopy(concepts)
            for k, v in overlay["concepts"].items():
                concepts.setdefault("concepts", {})[k] = deep_merge(concepts["concepts"].get(k) or {}, v)
    except BuildError as exc:
        print("build failed: %s" % exc)
        return 2

    for w in warnings[:40]:
        print("  warn  " + w)
    if len(warnings) > 40:
        print("  warn  … %d more" % (len(warnings) - 40))
    if errors:
        for e in errors[:60]:
            print("  ERROR " + e)
        if len(errors) > 60:
            print("  ERROR … %d more" % (len(errors) - 60))
        print("build failed: %d error(s) — fix atlas.json and re-run" % len(errors))
        return 1
    curated = sum(1 for f in data["flows"] if f.get("curated"))
    print("atlas · %s: %d nodes, %d edges, %d flows (%d curated), %d entities, %d warnings" % (
        data["project"].get("name"), len(data["nodes"]), len(data["edges"]), len(data["flows"]), curated,
        len(data["entities"]), len(warnings)))
    if args.check:
        return 0
    template = Path(args.template).read_text(encoding="utf-8")
    html = render(data, concepts, template)
    out = Path(args.out).resolve() if args.out else d / "index.html"
    out.write_text(html, encoding="utf-8")
    print("wrote %s (%.1f MB)" % (out.as_posix(), out.stat().st_size / 1e6))
    print("open: %s" % out.as_uri())
    if args.open:
        webbrowser.open(out.as_uri())
    return 0


if __name__ == "__main__":
    sys.exit(main())
