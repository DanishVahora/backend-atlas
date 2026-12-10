#!/usr/bin/env python3
"""atlas_polyglot.py - non-Python extraction for backend-atlas.

Statically scans a repository (regex / line based, stdlib only, never executes code) for:
  * HTTP routes: Express / Koa / Hono / Fastify / Hapi, NestJS, Next.js (+ Nuxt, SvelteKit),
    Spring / JAX-RS / Micronaut, Go (gin, echo, chi, gorilla/mux, net/http, fiber, httprouter),
    Rails, Laravel / Lumen, ASP.NET Core (controllers + minimal APIs).
  * Entities: Prisma, TypeORM, JPA, Mongoose (+ Drizzle, Rails db/schema.rb, Laravel migrations).
  * Import graph: JS/TS, Go, Java/Kotlin (C#, PHP, Ruby best-effort).

Public API:  extract(repo_root: pathlib.Path, files: list[pathlib.Path]) -> dict
CLI:         python atlas_polyglot.py <repo_path>      (prints the JSON)
             python atlas_polyglot.py --selftest       (fixture tests, PASS/FAIL per fixture)
"""
from __future__ import annotations

import bisect
import json
import os
import pathlib
import posixpath
import re
import sys
import time
from typing import Callable, Dict, List, Optional, Set, Tuple

__all__ = ["extract"]

MAX_FILE_BYTES = 1_000_000
TIME_BUDGET_S = 45.0
MAX_WARNINGS = 150
MAX_PREFIXES = 8

IGNORED_DIRS = frozenset({
    "node_modules", "vendor", "dist", "build", ".next", ".nuxt", ".output", ".svelte-kit", "target",
    "bin", "obj", ".git", ".hg", ".svn", "coverage", ".turbo", ".cache", ".parcel-cache", "__pycache__",
    ".venv", "venv", ".gradle", ".idea", ".vscode", "out", "bower_components", "jspm_packages",
    ".terraform", ".serverless", ".vercel", ".angular", ".expo", ".yarn", ".pnpm-store",
})
JS_EXTS = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts")
_LANG_BY_EXT = {
    ".js": "js", ".jsx": "js", ".mjs": "js", ".cjs": "js", ".ts": "js", ".tsx": "js", ".mts": "js",
    ".cts": "js", ".go": "go", ".java": "java", ".kt": "java", ".kts": "java", ".cs": "cs",
    ".php": "php", ".rb": "ruby", ".prisma": "prisma",
}
# Route declarations inside tests / examples / fixtures are not part of the app.
_TEST_PATH = re.compile(
    r"(?:^|/)(?:__tests__|__mocks__|__fixtures__|tests?|specs?|e2e|cypress|playwright|testdata|"
    r"test-utils|mocks?|fixtures?)/"
    r"|\.(?:test|spec|e2e|stories|story|cy)\.[A-Za-z]+$|_test\.go$|(?:Tests?|IT|Spec)\.(?:java|kt|cs)$"
    r"|_spec\.rb$|(?:^|/)src/test/", re.I)


# ════════════════════════════════════════════════════════════════════════════
# Text helpers: comment stripping, line index, bracket matching, string literals
# ════════════════════════════════════════════════════════════════════════════

def _blank(s: str) -> str:
    if "\n" not in s:
        return " " * len(s)
    return "\n".join(" " * len(part) for part in s.split("\n"))


_C_CMT = r"//[^\n]*|/\*.*?(?:\*/|\Z)"
_SQ1 = r"'(?:\\.|[^'\\\n])*'?"
_DQ1 = r'"(?:\\.|[^"\\\n])*"?'
_SQM = r"'(?:\\.|[^'\\])*'?"
_DQM = r'"(?:\\.|[^"\\])*"?'
_TOKENIZERS = {
    # JS/TS: strings, template literals, regex literals (after an operator) are kept verbatim.
    "js": re.compile(r"(?P<c>" + _C_CMT + r")|(?P<s>" + _DQ1 + "|" + _SQ1 + r"|`(?:\\.|[^`\\])*`?)"
                     r"|(?P<r>(?<=[(,=:\[!&|?;{}])[ \t]*/(?![*/])(?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\n\[])+/)", re.S),
    "go": re.compile(r"(?P<c>" + _C_CMT + r")|(?P<s>" + _DQ1 + "|" + _SQ1 + r"|`[^`]*`?)", re.S),
    "java": re.compile(r"(?P<c>" + _C_CMT + r')|(?P<s>"""[\s\S]*?(?:"""|\Z)|' + _DQ1 + "|" + _SQ1 + ")", re.S),
    "cs": re.compile(r"(?P<c>" + _C_CMT + r')|(?P<s>"""[\s\S]*?(?:"""|\Z)|\$?@\$?"(?:""|[^"])*"?|'
                     + _DQ1 + "|" + _SQ1 + ")", re.S),
    "php": re.compile(r"(?P<c>//[^\n]*|\#(?!\[)[^\n]*|/\*.*?(?:\*/|\Z))|(?P<s>" + _DQM + "|" + _SQM + ")", re.S),
    "ruby": re.compile(r"(?P<c>^=begin\b.*?(?:^=end\b[^\n]*|\Z)|\#(?!\{)[^\n]*)|(?P<s>" + _DQM + "|" + _SQM + ")",
                       re.S | re.M),
    "prisma": re.compile(r"(?P<c>" + _C_CMT + r")|(?P<s>" + _DQ1 + ")", re.S),
}


def strip_comments(text: str, lang: str) -> str:
    """Blank out comments (same length, newlines kept) without touching string literals."""
    rx = _TOKENIZERS.get(lang)
    if rx is None or not text:
        return text

    def _repl(m):
        return _blank(m.group(0)) if m.lastgroup == "c" else m.group(0)
    try:
        return rx.sub(_repl, text)
    except Exception:
        return text


class LineIndex:
    __slots__ = ("_nl",)

    def __init__(self, text: str):
        self._nl = [m.start() for m in re.finditer("\n", text)]

    def line(self, offset: int) -> int:
        return bisect.bisect_left(self._nl, offset) + 1


_SCAN_RE = re.compile(r"""[()\[\]{}'"`,]""")
_SKIP_STR = {"'": re.compile(_SQ1), '"': re.compile(_DQ1), "`": re.compile(r"`(?:\\.|[^`\\])*`?", re.S)}
_SKIP_GO_BT = re.compile(r"`[^`]*`?")
_OPENERS = "([{"
_CLOSERS = ")]}"


def split_args(text: str, open_idx: int, limit: int = 300_000, go_raw: bool = False):
    """text[open_idx] is '(', '[' or '{'. Returns ([(start, end), ...] top-level comma separated
    argument spans, close_idx). close_idx is -1 when the bracket is not closed within `limit`."""
    end_limit = min(len(text), open_idx + limit)
    args: List[Tuple[int, int]] = []
    depth = 0
    start = open_idx + 1
    i = open_idx
    while True:
        m = _SCAN_RE.search(text, i, end_limit)
        if not m:
            if text[start:end_limit].strip():
                args.append((start, end_limit))
            return args, -1
        ch, j = m.group(), m.start()
        if ch in "'\"`":
            rx = _SKIP_GO_BT if (go_raw and ch == "`") else _SKIP_STR[ch]
            sm = rx.match(text, j)
            i = sm.end() if sm and sm.end() > j else j + 1
        elif ch in _OPENERS:
            depth += 1
            i = j + 1
        elif ch in _CLOSERS:
            depth -= 1
            if depth <= 0:
                if text[start:j].strip():
                    args.append((start, j))
                return args, j
            i = j + 1
        else:  # comma
            if depth == 1:
                args.append((start, j))
                start = j + 1
            i = j + 1


def arg_texts(text: str, spans) -> List[str]:
    return [text[s:e].strip() for s, e in spans]


def split_top(s: str, sep: str = ",") -> List[str]:
    """Split a short expression on top-level separators (brackets and strings respected)."""
    out, depth, cur, i, n = [], 0, [], 0, len(s)
    while i < n:
        ch = s[i]
        if ch in "'\"`":
            rx = _SKIP_STR[ch]
            m = rx.match(s, i)
            j = m.end() if m and m.end() > i else i + 1
            cur.append(s[i:j])
            i = j
            continue
        if ch in _OPENERS:
            depth += 1
        elif ch in _CLOSERS:
            depth -= 1
        if ch == sep and depth == 0:
            out.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
        i += 1
    tail = "".join(cur).strip()
    if tail:
        out.append(tail)
    return out


_STR_LIT = re.compile(r"""\s*(?:'((?:\\.|[^'\\\n])*)'|"((?:\\.|[^"\\\n])*)"|`((?:\\.|[^`\\])*)`)\s*""", re.S)
_IDENT_EXPR = re.compile(r"\s*([A-Za-z_$][\w$]*(?:\s*(?:\.|::|->)\s*[A-Za-z_$][\w$]*)*)\s*")
_PLUS = re.compile(r"\s*(?:\+|\.(?=\s*['\"$A-Za-z_]))\s*")
_PLUS_JS = re.compile(r"\s*\+\s*")
_TPL_INTERP = re.compile(r"\$\{([^{}]*)\}")
_UNESC = re.compile(r"\\(.)", re.S)
_SIMPLE_REF = re.compile(r"[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*\Z")

Resolver = Callable[[str, int], Optional[str]]


def static_string(expr: Optional[str], resolver: Optional[Resolver] = None, depth: int = 0,
                  php_concat: bool = False):
    """Evaluate a static string expression: 'a', "a", `a${x}`, CONST, 'a' + CONST ...
    Returns (value, has_literal, fully_resolved) or None when it is not a string expression.
    Unknown identifiers / interpolations become '{param}'."""
    if expr is None:
        return None
    s = expr.strip()
    s = re.sub(r"\s+as\s+const\s*$", "", s)
    while s.startswith("(") and s.endswith(")") and len(split_top(s[1:-1])) == 1 and s[1:-1].strip():
        s = s[1:-1].strip()
    if not s:
        return None
    pos, n, pieces, has_lit, ok = 0, len(s), [], False, True
    plus = _PLUS if php_concat else _PLUS_JS
    while pos < n:
        m = _STR_LIT.match(s, pos)
        if m and m.end() > pos:
            if m.group(3) is not None:
                def _sub(mm):
                    inner = mm.group(1).strip()
                    if resolver and depth < 6 and _SIMPLE_REF.match(inner):
                        v = resolver(inner, depth + 1)
                        if v is not None:
                            return v
                    return "{param}"
                val = _TPL_INTERP.sub(_sub, m.group(3))
                val = re.sub(r"\$\{.*?\}", "{param}", val, flags=re.S)
            else:
                val = m.group(1) if m.group(1) is not None else m.group(2)
                if php_concat and m.group(2) is not None:
                    val = re.sub(r"\{?\$[A-Za-z_]\w*\}?", "{param}", val)
            pieces.append(_UNESC.sub(r"\1", val))
            has_lit = True
            pos = m.end()
        else:
            m = _IDENT_EXPR.match(s, pos)
            if not m or m.end() == pos:
                return None
            name = re.sub(r"\s+", "", m.group(1)).replace("::", ".").replace("->", ".")
            if name in ("true", "false", "null", "undefined", "None", "nil"):
                return None
            v = resolver(name, depth + 1) if (resolver and depth < 6) else None
            if v is None:
                pieces.append("{param}")
                ok = False
            else:
                pieces.append(v)
            pos = m.end()
        m2 = plus.match(s, pos)
        if m2 and m2.end() > pos and m2.end() < n:
            pos = m2.end()
            continue
        if s[pos:].strip():
            return None
        break
    return "".join(pieces), has_lit, ok


def first_string(expr: str) -> Optional[str]:
    """Value of the first plain string literal in expr (no evaluation)."""
    m = re.search(r"""'((?:\\.|[^'\\\n])*)'|"((?:\\.|[^"\\\n])*)"|`((?:\\.|[^`\\])*)`""", expr or "")
    if not m:
        return None
    return next(g for g in m.groups() if g is not None)


def all_strings(expr: str) -> List[str]:
    return [next(g for g in m.groups() if g is not None)
            for m in re.finditer(r"""'((?:\\.|[^'\\\n])*)'|"((?:\\.|[^"\\\n])*)"|`((?:\\.|[^`\\])*)`""", expr or "")]


# ════════════════════════════════════════════════════════════════════════════
# Path helpers
# ════════════════════════════════════════════════════════════════════════════

_P_GO_EXACT = re.compile(r"\{\$\}")
_P_BRACE = re.compile(r"\{\s*\*{0,2}([A-Za-z_][\w-]*)[^{}/]*\}")
_P_ANGLE = re.compile(r"<(?:[A-Za-z_]\w*:)?([A-Za-z_]\w*)>")
_P_BRACKET = re.compile(r"\[\[?(?:\.\.\.)?([A-Za-z_][\w-]*)(?:=[\w-]+)?\]\]?")
_P_COLON = re.compile(r"(?<![\w}\]]):([A-Za-z_]\w*)(?:\([^)/]*\))?[?+*]?")
_P_STAR = re.compile(r"\*([A-Za-z_]\w*)")


def norm_path(p) -> str:
    """Normalise a route path: leading '/', no duplicate or trailing '/', params as {name}."""
    if p is None:
        return "/"
    p = str(p).strip().strip("'\"`")
    if not p:
        return "/"
    if "://" in p:
        p = "/" + p.split("://", 1)[1].partition("/")[2]
    p = _P_GO_EXACT.sub("", p)
    p = _P_BRACE.sub(r"{\1}", p)
    p = _P_ANGLE.sub(r"{\1}", p)
    p = _P_BRACKET.sub(r"{\1}", p)
    p = _P_COLON.sub(r"{\1}", p)
    p = _P_STAR.sub(r"{\1}", p)
    segs = []
    for s in p.split("/"):
        s = s.strip()
        if not s or s == ".":
            continue
        if s in ("*", "**", "(.*)", "(*)", "{*}", ".*"):
            s = "{splat}"
        segs.append(s)
    return "/" + "/".join(segs)


def join_path(*parts) -> str:
    out = []
    for p in parts:
        if p is None:
            continue
        p = str(p).strip().strip("/")
        if p:
            out.append(p)
    return "/" + "/".join(out)


def singular(word: str) -> str:
    w = word or ""
    lw = w.lower()
    if lw.endswith("ies") and len(w) > 3:
        return w[:-3] + "y"
    if re.search(r"(?:ss|x|z|ch|sh)es$", lw) or lw.endswith("statuses"):
        return w[:-2]
    if lw.endswith("s") and not lw.endswith("ss") and len(w) > 1:
        return w[:-1]
    return w


def plural(word: str) -> str:
    w = word or ""
    lw = w.lower()
    if re.search(r"[^aeiou]y$", lw):
        return w[:-1] + "ies"
    if re.search(r"(?:s|x|z|ch|sh)$", lw):
        return w + "es"
    return w + "s"


def snake(name: str) -> str:
    s = re.sub(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])", "_", name or "")
    return s.replace("-", "_").lower()


_GROUP_SUFFIX = re.compile(r"(?i)[._-]?(?:routes?|router|routing|controllers?|handlers?|endpoints?|api)$")


def group_from_file(rel: str) -> str:
    parts = rel.split("/")
    stem = parts[-1].split(".")[0]
    if stem.lower() in ("index", "route", "+server", "mod", "__init__", ""):
        return parts[-2] if len(parts) >= 2 else (stem or "root")
    return _GROUP_SUFFIX.sub("", stem) or stem


def strip_suffix(name: str, *suffixes: str) -> str:
    for suf in suffixes:
        if name.endswith(suf) and len(name) > len(suf):
            return name[: -len(suf)]
    return name


# ════════════════════════════════════════════════════════════════════════════
# Shared extraction context
# ════════════════════════════════════════════════════════════════════════════

class _Ctx:
    def __init__(self, repo_root, files):
        self.root = os.path.abspath(str(repo_root))
        self.t0 = time.time()
        self.rels: List[str] = []
        self.abs: Dict[str, str] = {}
        self.routes: List[dict] = []
        self.entities: List[dict] = []
        self.imports: Dict[str, Dict[str, List[str]]] = {}
        self.frameworks: Set[str] = set()
        self.warnings: List[str] = []
        self._warn_overflow = 0
        seen: Set[str] = set()
        for f in files or []:
            try:
                a = os.path.abspath(str(f))
                r = os.path.relpath(a, self.root).replace(os.sep, "/")
            except (ValueError, TypeError, OSError):
                continue
            if r.startswith("../") or r in ("..", ".") or r in seen:
                continue
            parts = r.split("/")
            if any(p in IGNORED_DIRS for p in parts[:-1]):
                continue
            seen.add(r)
            self.rels.append(r)
            self.abs[r] = a
        self.rels.sort()
        self.relset = set(self.rels)
        self.lower_map = {r.lower(): r for r in self.rels}
        self.by_ext: Dict[str, List[str]] = {}
        self.dir_files: Dict[str, List[str]] = {}
        for r in self.rels:
            self.by_ext.setdefault(posixpath.splitext(r)[1].lower(), []).append(r)
            self.dir_files.setdefault(posixpath.dirname(r), []).append(r)

    def files_with(self, *exts: str) -> List[str]:
        out: List[str] = []
        for e in exts:
            out.extend(self.by_ext.get(e, []))
        return out

    def over_budget(self) -> bool:
        return time.time() - self.t0 > TIME_BUDGET_S

    def warn(self, msg: str):
        if len(self.warnings) < MAX_WARNINGS:
            self.warnings.append(msg)
        else:
            self._warn_overflow += 1

    def read(self, rel: str, lang: Optional[str] = None) -> Optional[str]:
        """File text with normalised newlines; comments blanked when `lang` is given."""
        try:
            p = self.abs.get(rel)
            if p is None or os.path.getsize(p) > MAX_FILE_BYTES:
                return None
            with open(p, "rb") as fh:
                data = fh.read()
            if b"\x00" in data[:4096]:
                return None
            txt = data.decode("utf-8", errors="replace")
            if txt.startswith("﻿"):
                txt = txt[1:]
            if "\r" in txt:
                txt = txt.replace("\r\n", "\n").replace("\r", "\n")
            return strip_comments(txt, lang) if lang else txt
        except Exception as exc:
            self.warn("could not read %s: %s" % (rel, exc))
            return None

    def add_route(self, framework: str, method: str, path, rel: str, line: int, handler=None,
                  group: Optional[str] = None, resolved: bool = True):
        method = (method or "ANY").upper().strip()
        if method in ("ALL", "*", "ANY", "MATCH"):
            method = "ANY"
        self.routes.append({
            "framework": framework, "method": method, "path": norm_path(path), "file": rel,
            "line": int(line) if line else 1, "handler": (handler or None) if handler != "" else None,
            "group": group or group_from_file(rel), "prefixResolved": bool(resolved)})
        self.frameworks.add(framework)

    def add_imports(self, rel: str, external, internal):
        ext = sorted({e for e in external if e})
        inte = sorted({i for i in internal if i and i != rel})
        if ext or inte:
            self.imports[rel] = {"external": ext, "internal": inte}


def is_test_path(rel: str) -> bool:
    return bool(_TEST_PATH.search(rel))


# ════════════════════════════════════════════════════════════════════════════
# JS / TS module resolution (relative, @/ ~/ aliases, tsconfig paths, workspaces)
# ════════════════════════════════════════════════════════════════════════════

def load_json_loose(text: Optional[str]):
    if not text:
        return None
    try:
        return json.loads(text)
    except Exception:
        pass
    try:
        t = strip_comments(text, "js")
        t = re.sub(r",\s*([}\]])", r"\1", t)
        return json.loads(t)
    except Exception:
        return None


def js_pkg_name(spec: str) -> str:
    s = spec.split("?")[0]
    if s.startswith("node:"):
        return s[5:].split("/")[0]
    if s.startswith("@"):
        parts = s.split("/")
        return "/".join(parts[:2]) if len(parts) >= 2 else s
    return s.split("/")[0]


class _JsResolver:
    def __init__(self, ctx: _Ctx):
        self.ctx = ctx
        self.rs = ctx.relset
        self.cfgs: List[Tuple[str, Optional[str], List[Tuple[str, bool, List[str]]]]] = []
        self.workspaces: Dict[str, Tuple[str, List[str]]] = {}
        self.deps: Set[str] = set()
        self._cache: Dict[Tuple[str, str], Optional[Tuple[str, str]]] = {}
        for rel in ctx.rels:
            name = posixpath.basename(rel)
            if name == "package.json":
                self._load_pkg(rel)
            elif name in ("tsconfig.json", "jsconfig.json", "tsconfig.base.json"):
                self._load_tsconfig(rel)
        self.cfgs.sort(key=lambda c: -len(c[0]))

    def _load_pkg(self, rel):
        data = load_json_loose(self.ctx.read(rel))
        if not isinstance(data, dict):
            return
        for key in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
            if isinstance(data.get(key), dict):
                self.deps.update(k for k in data[key] if isinstance(k, str))
        name = data.get("name")
        d = posixpath.dirname(rel)
        if isinstance(name, str) and name and d:
            entries = [data.get(k) for k in ("source", "module", "main", "types")]
            exp = data.get("exports")
            if isinstance(exp, str):
                entries.append(exp)
            elif isinstance(exp, dict) and isinstance(exp.get("."), (str, dict)):
                dot = exp["."]
                entries.append(dot if isinstance(dot, str) else (dot.get("import") or dot.get("default")))
            self.workspaces[name] = (d, [e for e in entries if isinstance(e, str)])

    def _load_tsconfig(self, rel):
        data = load_json_loose(self.ctx.read(rel))
        co = (data or {}).get("compilerOptions") if isinstance(data, dict) else None
        if not isinstance(co, dict):
            return
        d = posixpath.dirname(rel)
        base = co.get("baseUrl")
        base_dir = None
        if isinstance(base, str):
            base_dir = posixpath.normpath(posixpath.join(d, base))
            base_dir = "" if base_dir == "." else base_dir
        paths = []
        root_for_paths = base_dir if base_dir is not None else d
        if isinstance(co.get("paths"), dict):
            for alias, targets in co["paths"].items():
                if not isinstance(alias, str) or not isinstance(targets, list):
                    continue
                wild = alias.endswith("*")
                pre = alias[:-1] if wild else alias
                tl = []
                for t in targets:
                    if isinstance(t, str):
                        t = t[:-1] if t.endswith("*") else t
                        j = posixpath.normpath(posixpath.join(root_for_paths, t)) if t else root_for_paths
                        tl.append("" if j == "." else j)
                paths.append((pre, wild, tl))
            paths.sort(key=lambda p: -len(p[0]))
        self.cfgs.append((d, base_dir, paths))

    def try_file(self, base: str) -> Optional[str]:
        if not base or base == "." or base.startswith("../") or base == "..":
            return None
        base = base.lstrip("/")
        rs = self.rs
        if base in rs:
            return base
        root, ext = posixpath.splitext(base)
        if ext in (".js", ".jsx", ".mjs", ".cjs"):
            for alt in (".ts", ".tsx", ".mts", ".cts"):
                if root + alt in rs:
                    return root + alt
        for e in JS_EXTS + (".json", ".vue", ".svelte"):
            if base + e in rs:
                return base + e
        for e in JS_EXTS:
            if base + "/index" + e in rs:
                return base + "/index" + e
        return None

    def _join(self, d: str, rest: str) -> str:
        j = posixpath.normpath(posixpath.join(d, rest)) if d else posixpath.normpath(rest)
        return "" if j == "." else j

    def resolve(self, from_rel: str, spec: str):
        """-> ("internal", rel) | ("external", package) | None"""
        key = (posixpath.dirname(from_rel), spec)
        if key in self._cache:
            return self._cache[key]
        r = self._resolve(from_rel, spec)
        self._cache[key] = r
        return r

    def _resolve(self, from_rel: str, spec: str):
        s = (spec or "").strip().split("?")[0]
        if not s or s.startswith(("http:", "https:", "data:", "virtual:", "\0", "#", "$")):
            return None
        if s.startswith("."):
            r = self.try_file(self._join(posixpath.dirname(from_rel), s))
            return ("internal", r) if r else None
        if s.startswith(("@/", "~/")) or s in ("@", "~"):
            rest = s[2:]
            parts = from_rel.split("/")[:-1]
            cands = []
            if "src" in parts:
                idx = len(parts) - 1 - parts[::-1].index("src")
                cands.append("/".join(parts[: idx + 1] + [rest]))
            cands += ["src/" + rest, rest]
            for c in cands:
                r = self.try_file(c)
                if r:
                    return ("internal", r)
            if s.startswith("~/"):
                return None
        for d, base_dir, paths in self.cfgs:
            if d and not from_rel.startswith(d + "/"):
                continue
            for pre, wild, targets in paths:
                if (wild and s.startswith(pre)) or (not wild and s == pre):
                    rest = s[len(pre):] if wild else ""
                    for t in targets:
                        r = self.try_file(self._join(t, rest) if rest else t)
                        if r:
                            return ("internal", r)
            if base_dir is not None:
                r = self.try_file(self._join(base_dir, s))
                if r:
                    return ("internal", r)
        pkg = js_pkg_name(s)
        ws = self.workspaces.get(pkg)
        if ws:
            d, entries = ws
            sub = s[len(pkg):].lstrip("/")
            cands = [self._join(d, sub), self._join(d, "src/" + sub)] if sub else \
                [self._join(d, e) for e in entries] + [self._join(d, "src/index"), self._join(d, "index")]
            for c in cands:
                r = self.try_file(c)
                if r:
                    return ("internal", r)
        if s.startswith("/"):
            return None
        return ("external", pkg)


# ════════════════════════════════════════════════════════════════════════════
# JS / TS phase 1: per-file facts (imports, consts, routers, mounts, route candidates)
# ════════════════════════════════════════════════════════════════════════════

_JS_IMPORT_FROM = re.compile(r"""(?<![\w$.])(import|export)\s+([\w$\s{},*]{0,800}?)\bfrom\s*(['"])([^'"\n]+)\3""")
_JS_IMPORT_BARE = re.compile(r"""(?<![\w$.])import\s*(['"])([^'"\n]+)\1""")
_JS_IMPORT_DYN = re.compile(r"""(?<![\w$.])import\s*\(\s*(['"`])([^'"`\n$]+)\1\s*\)""")
_JS_REQUIRE = re.compile(r"""(?<![\w$.])require\s*\(\s*(['"`])([^'"`\n$]+)\1\s*\)""")
_JS_REQ_BIND = re.compile(r"""(?<![\w$.])(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:await\s+)?(?:require|import)"""
                          r"""\s*\(\s*(['"`])([^'"`\n]+)\2\s*\)(?:\s*\.\s*([A-Za-z_$][\w$]*))?""")
_JS_REQ_DESTR = re.compile(r"""(?<![\w$.])(?:const|let|var)\s*\{([^{}]*)\}\s*=\s*(?:await\s+)?(?:require|import)"""
                           r"""\s*\(\s*(['"`])([^'"`\n]+)\2\s*\)""")
_JS_IMPORT_EQ = re.compile(r"""(?<![\w$.])import\s+([A-Za-z_$][\w$]*)\s*=\s*require\s*\(\s*(['"])([^'"\n]+)\2\s*\)""")
_JS_EXPORT_DEFAULT = re.compile(r"(?<![\w$.])export\s+default\s+(?:(async\s+)?function\b\s*\*?\s*([A-Za-z_$][\w$]*)?"
                                r"\s*\(\s*([A-Za-z_$][\w$]*)?|([A-Za-z_$][\w$]*)\s*(?:;|\n|$)|(?:async\s*)?\(\s*"
                                r"([A-Za-z_$][\w$]*)?[^)]{0,300}\)\s*(?::[^=]{1,200}?)?=>)")
_JS_MODULE_EXPORTS = re.compile(r"(?<![\w$.])module\s*\.\s*exports\s*=\s*")
_JS_EXPORTS_PROP = re.compile(r"(?<![\w$.])(?:module\s*\.\s*)?exports\s*\.\s*([A-Za-z_$][\w$]*)\s*=\s*([^;\n]+)")
_JS_EXPORT_NAMED = re.compile(r"(?<![\w$.])export\s*\{([^{}]*)\}(?!\s*from\b)")
_JS_EXPORT_DECL = re.compile(r"(?<![\w$.])export\s+(?:declare\s+)?(?:const|let|var|function\*?|async\s+function|class)"
                             r"\s+([A-Za-z_$][\w$]*)")
_JS_CONST_STR = re.compile(r"""(?<![\w$.])(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::\s*string\s*)?="""
                           r"""\s*(?=['"`]|[A-Za-z_$][\w$.]*\s*\+)([^;\n]{1,400})""")
_JS_FIELD_STR = re.compile(r"""(?:(?:(?:public|private|protected|readonly|static)\s+)+|this\s*\.\s*)([A-Za-z_$][\w$]*)"""
                           r"""\s*(?::\s*string\s*)?=\s*(?=['"`])([^;\n]{1,300})""")
_JS_CONST_OBJ = re.compile(r"(?<![\w$.])(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::\s*[^=;\n]+)?=\s*\{")
_JS_ASSIGN = re.compile(r"(?<![\w$])(?:(?:const|let|var)\s+|this\s*\.\s*|(?:(?:public|private|protected|readonly)\s+)+)"
                        r"([A-Za-z_$][\w$]*)\s*(?::\s*[^=;\n]+?)?=\s*(?:await\s+)?(?=[A-Za-z_$(])")
_RHS_ROUTER = re.compile(r"(?:(?:express\s*\.\s*)?Router\s*\(|require\s*\(\s*['\"]express['\"]\s*\)\s*\.\s*Router\s*\(|"
                         r"new\s+(?:Koa)?Router\b)")
_RHS_APP = re.compile(r"(?:express\s*\(|require\s*\(\s*['\"]express['\"]\s*\)\s*\(|new\s+Koa\b|[Ff]astify\s*\(|"
                      r"Hapi\s*\.\s*server\s*\(|new\s+(?:OpenAPI)?Hono\b|new\s+Elysia\b|polka\s*\(|"
                      r"restify\s*\.\s*createServer\s*\()")
_RHS_BASEPATH = re.compile(r"([A-Za-z_$][\w$]*)\s*\.\s*basePath\s*\(")
_JS_CALL = re.compile(r"(?<![\w$.])((?:this\s*\.\s*)?[A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*?)\s*\.\s*"
                      r"(get|post|put|patch|delete|del|options|head|all|ws|route|use|on|register|prefix)"
                      r"\s*(?:<[^<>()]*>)?\s*\(")
_JS_CHAIN = re.compile(r"\s*\.\s*(get|post|put|patch|delete|del|options|head|all|ws|route|use|on|register)"
                       r"\s*(?:<[^<>()]*>)?\s*\(")
_JS_FNCALL_MOUNT = re.compile(r"""(?<![\w$.])(?:require\s*\(\s*(['"])([^'"]+)\1\s*\)|([A-Za-z_$][\w$]*))"""
                              r"""(?:\s*\.\s*default)?\s*\(\s*([A-Za-z_$][\w$]*)\s*[,)]""")
_JS_VERBS = {"get": "GET", "post": "POST", "put": "PUT", "patch": "PATCH", "delete": "DELETE", "del": "DELETE",
             "options": "OPTIONS", "head": "HEAD", "all": "ANY", "ws": "WS"}
_HTTP_VERBS = {"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"}
_JS_FW_PKG = {"express": "express", "express-ws": "express", "koa": "koa", "@koa/router": "koa",
              "koa-router": "koa", "hono": "hono", "@hono/zod-openapi": "hono", "fastify": "fastify",
              "@fastify/autoload": "fastify", "@hapi/hapi": "hapi", "hapi": "hapi", "restify": "restify",
              "polka": "polka", "elysia": "elysia"}
_JS_REPO_FW = {"express": "express", "koa": "koa", "@koa/router": "koa", "koa-router": "koa", "hono": "hono",
               "fastify": "fastify", "@hapi/hapi": "hapi", "restify": "restify", "@nestjs/core": "nestjs",
               "next": "nextjs", "nuxt": "nuxt", "@sveltejs/kit": "sveltekit", "elysia": "elysia"}
_JS_FRONTEND_PKG = {"react", "react-dom", "vue", "svelte", "@angular/core", "solid-js", "preact", "@remix-run/react",
                    "react-native", "@tanstack/react-query", "swr", "jquery", "@vue/runtime-core", "lit"}
_JS_DENY = frozenset("""axios http https $http client httpclient request req res response superagent supertest agent
 fetch ky got needle map cache redis store headers params query searchparams urlparams cookies cookie session config
 conf nconf env localstorage sessionstorage storage _ lodash reflect object form formdata url wrapper page cy browser
 mock nock jest sinon vi ctx context this window document navigator location history settings options opts props state
 data result results item items list set collection model db knex prisma repo repository weakmap emitter events socket
 io ws wss channel queue job bull bullmq cron i18n i18next translation s3 bucket process cluster stream""".split())
_JS_STRONG = re.compile(r"^(?:app|router|server|fastify)$|(?:Router|router)$")
_FN_START = re.compile(r"^(?:async\s+)?function\b\s*\*?\s*([A-Za-z_$][\w$]*)?\s*\(")
_ARROW = re.compile(r"^(?:async\s*)?(?:\([^()]*\)|[A-Za-z_$][\w$]*)\s*(?::\s*[^=]+?)?\s*=>")
_MEMBER = re.compile(r"^(?:this\s*\.\s*)?([A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*)(?:\s*\.\s*bind\s*\([^()]*\))?$")
_CALLEE = re.compile(r"^(?:await\s+)?((?:this\s*\.\s*)?[A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*)\s*\(")
_T_REQ = re.compile(r"""^(?:await\s+)?(?:require|import)\s*\(\s*(['"`])([^'"`]+)\1\s*\)(?:\s*\.\s*([A-Za-z_$][\w$]*))?"""
                    r"""(?:\s*\(\s*\))?$""")
_IS_STRISH = re.compile(r"""\s*(?:['"`]|[A-Za-z_$][\w$.]*\s*\+\s*['"`])""")
_IS_IDENT = re.compile(r"(?:this\.)?[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*\Z")


def js_handler_name(x: str, depth: int = 0) -> Optional[str]:
    x = (x or "").strip()
    if not x or depth > 3:
        return None
    m = _FN_START.match(x)
    if m:
        return m.group(1)
    if _ARROW.match(x):
        return None
    m = _MEMBER.match(x)
    if m:
        name = re.split(r"\s*\.\s*", m.group(1))[-1]
        return None if name in ("undefined", "null") else name
    if x.startswith("[") and x.endswith("]"):
        parts = split_top(x[1:-1])
        return js_handler_name(parts[-1], depth + 1) if parts else None
    if x.startswith("{"):
        mm = re.search(r"\bhandler\s*:\s*([^,}]+)", x)
        return js_handler_name(mm.group(1), depth + 1) if mm else None
    m = _CALLEE.match(x)
    if m and x.endswith(")"):
        inner = split_top(x[m.end():-1])
        if not inner:
            return re.split(r"\s*\.\s*", m.group(1))[-1]
        return js_handler_name(inner[-1], depth + 1)
    return None


def _parse_import_clause(clause: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    c = re.sub(r"^\s*type\s+", "", clause or "")
    m = re.search(r"\{([^}]*)\}", c)
    if m:
        for part in m.group(1).split(","):
            part = re.sub(r"^\s*type\s+", "", part.strip())
            mm = re.match(r"([\w$]+)(?:\s+as\s+([\w$]+))?$", part)
            if mm:
                out[mm.group(2) or mm.group(1)] = mm.group(1)
        c = c[:m.start()] + c[m.end():]
    m = re.search(r"\*\s*as\s+([\w$]+)", c)
    if m:
        out[m.group(1)] = "*"
        c = c[:m.start()] + c[m.end():]
    for tok in re.findall(r"[\w$]+", c):
        out[tok] = "default"
        break
    return out


class _JsFile:
    def __init__(self, rel: str):
        self.rel = rel
        self.bindings: Dict[str, Tuple[str, str]] = {}
        self.targets: Dict[str, Tuple[Optional[str], str]] = {}
        self.consts: Dict[str, str] = {}
        self.export_map: Dict[str, tuple] = {}
        self.default_var: Optional[str] = None
        self.fw: Optional[str] = None
        self.evidence = False
        self.frontend = False
        self.app_vars: Set[str] = set()
        self.router_vars: Set[str] = set()
        self.own_prefix: Dict[str, str] = {}
        self.local_mounts: List[Tuple[str, Optional[str], str]] = []
        self.mounts: List[tuple] = []
        self.calls: List[tuple] = []
        self.cands: List[dict] = []
        self.receivers: Set[str] = set()
        self.closures: List[Tuple[int, int, str, str]] = []
        self.call_alias: Dict[str, str] = {}


_BASEPATH_CHAIN = re.compile(r"\s*\.\s*basePath\s*\(")


def _js_target(x: str):
    x = (x or "").strip()
    m = _T_REQ.match(x)
    if m:
        return ("spec", m.group(2), m.group(3) or "default")
    m = re.match(r"^([A-Za-z_$][\w$]*)\s*\.\s*(?:routes|middleware)\s*\(\s*\)$", x)
    if m:
        return ("var", m.group(1))
    m = re.match(r"^(?:this\s*\.\s*)?([A-Za-z_$][\w$]*)(?:\s*\.\s*default)?$", x)
    if m:
        return ("var", m.group(1))
    m = re.match(r"^([A-Za-z_$][\w$]*)\s*\.\s*([A-Za-z_$][\w$]*)$", x)
    if m:
        return ("member", m.group(1), m.group(2))
    m = re.match(r"^(?:await\s+)?([A-Za-z_$][\w$]*)\s*\(", x)
    if m and x.endswith(")"):
        return ("call", m.group(1))
    return None


class _JsScanner:
    """Phase-1 extraction for one JS/TS file (comment-stripped text)."""

    def __init__(self, jf: _JsFile, text: str, li: LineIndex):
        self.jf, self.text, self.li = jf, text, li

    def run(self):
        jf, text = self.jf, self.text
        self._exports()
        self._consts()
        for m in _JS_ASSIGN.finditer(text):
            self._assignment(m)
        for m in _JS_CALL.finditer(text):
            recv = re.sub(r"\s+", "", m.group(1))
            parts = recv.split(".")
            var = parts[-1]
            if parts[0] != "this" and parts[0].lower() in ("axios", "http", "https", "$http", "superagent",
                                                         "supertest", "request", "cy", "chai", "nock", "fetch"):
                continue
            if var.lower() in _JS_DENY or recv == "this":
                continue
            try:
                self._chain(var, m.group(2), m.start(2), m.end() - 1)
            except Exception:
                continue
        known = jf.app_vars | jf.router_vars | jf.receivers | {"app", "router", "server", "fastify"}
        if not (jf.bindings and (jf.app_vars or jf.router_vars or jf.receivers
                                 or re.search(r"\b(?:app|router|server|fastify)\b", text))):
            return
        for m in _JS_FNCALL_MOUNT.finditer(text):
            argv = m.group(4)
            if argv not in known:
                continue
            if m.group(2):
                jf.calls.append((("spec", m.group(2), "default"), argv, self.li.line(m.start())))
            elif m.group(3) in jf.bindings:
                jf.calls.append((("var", m.group(3)), argv, self.li.line(m.start())))

    # -- exports / consts -------------------------------------------------
    def _exports(self):
        jf, text = self.jf, self.text
        if "export" not in text:
            return
        for m in (_JS_IMPORT_FROM.finditer(text) if "from" in text else ()):
            if m.group(1) != "export":
                continue
            clause, spec = m.group(2).strip(), m.group(4)
            if clause.startswith("*"):
                mm = re.match(r"\*\s*as\s+([\w$]+)", clause)
                if mm:
                    jf.export_map[mm.group(1)] = ("spec", spec, "*")
                continue
            for part in re.sub(r"[{}]", "", clause).split(","):
                mm = re.match(r"\s*(?:type\s+)?([\w$]+)(?:\s+as\s+([\w$]+))?\s*$", part)
                if mm:
                    jf.export_map[mm.group(2) or mm.group(1)] = ("spec", spec, mm.group(1))
        for m in _JS_EXPORT_DEFAULT.finditer(text):
            if m.group(4) and m.group(4) not in ("function", "async", "class", "new", "await"):
                jf.default_var = m.group(4)
        for m in _JS_EXPORT_DECL.finditer(text):
            jf.export_map.setdefault(m.group(1), ("local", m.group(1)))
        for m in _JS_EXPORT_NAMED.finditer(text):
            for part in m.group(1).split(","):
                mm = re.match(r"\s*(?:type\s+)?([\w$]+)(?:\s+as\s+([\w$]+))?\s*$", part)
                if mm:
                    jf.export_map[mm.group(2) or mm.group(1)] = ("local", mm.group(1))
        for m in _JS_MODULE_EXPORTS.finditer(text):
            rest = text[m.end(): m.end() + 2000]
            t = _T_REQ.match(rest.split("\n")[0].strip().rstrip(";"))
            if t:
                jf.export_map["default"] = ("spec", t.group(2), t.group(3) or "default")
                continue
            mm = re.match(r"([A-Za-z_$][\w$]*)\s*(?:;|\n|$)", rest)
            if mm:
                jf.default_var = mm.group(1)
                continue
            if rest.startswith("{"):
                spans, _ = split_args(text, m.end())
                for ent in arg_texts(text, spans):
                    em = re.match(r"([\w$]+)\s*(?::\s*(.+))?$", ent, re.S)
                    if not em:
                        continue
                    key, val = em.group(1), (em.group(2) or em.group(1)).strip()
                    t = _T_REQ.match(val)
                    if t:
                        jf.export_map[key] = ("spec", t.group(2), t.group(3) or "default")
                    elif re.match(r"[A-Za-z_$][\w$]*$", val):
                        jf.export_map[key] = ("local", val)
        for m in _JS_EXPORTS_PROP.finditer(text):
            key, val = m.group(1), m.group(2).strip().rstrip(";")
            t = _T_REQ.match(val)
            if t:
                jf.export_map[key] = ("spec", t.group(2), t.group(3) or "default")
            elif re.match(r"[A-Za-z_$][\w$]*$", val):
                jf.export_map[key] = ("local", val)

    def _consts(self):
        jf, text = self.jf, self.text
        for m in _JS_CONST_STR.finditer(text):
            jf.consts.setdefault(m.group(1), m.group(2).strip().rstrip(","))
        for m in _JS_FIELD_STR.finditer(text):
            jf.consts.setdefault("this." + m.group(1), m.group(2).strip().rstrip(","))
        for m in _JS_CONST_OBJ.finditer(text):
            self._obj_consts(m.group(1), m.end() - 1, 0)

    def _obj_consts(self, prefix: str, open_idx: int, depth: int):
        spans, close = split_args(self.text, open_idx, limit=20000)
        for s, e in spans:
            ent = self.text[s:e].strip()
            em = re.match(r"""['"]?([\w$]+)['"]?\s*:\s*(.+)$""", ent, re.S)
            if not em:
                continue
            key, val = prefix + "." + em.group(1), em.group(2).strip()
            if val[:1] in "'\"`":
                self.jf.consts.setdefault(key, val)
            elif val.startswith("{") and depth < 2:
                self._obj_consts(key, s + ent.index("{", ent.index(":")) + (len(self.text[s:e]) - len(self.text[s:e].lstrip())), depth + 1)

    # -- router / app variable definitions ---------------------------------
    def _assignment(self, m):
        jf, text = self.jf, self.text
        var, pos = m.group(1), m.end()
        rhs = text[pos: pos + 240]
        is_router = bool(_RHS_ROUTER.match(rhs))
        is_app = not is_router and bool(_RHS_APP.match(rhs))
        cm0 = re.match(r"(?:new\s+)?([A-Za-z_$][\w$]*)\s*\(", rhs)
        if cm0 and cm0.group(1) in jf.bindings and not (is_router or is_app):
            jf.call_alias[var] = cm0.group(1)
        mb = _RHS_BASEPATH.match(rhs)
        if mb:
            open_idx = pos + mb.end() - 1
            spans, close = split_args(text, open_idx)
            if spans:
                jf.local_mounts.append((mb.group(1), text[spans[0][0]:spans[0][1]].strip(), var))
                jf.router_vars.add(var)
            return
        if not (is_router or is_app):
            return
        (jf.router_vars if is_router else jf.app_vars).add(var)
        if "Hono" in rhs[:20]:
            jf.router_vars.add(var)
        p = rhs.find("(")
        if p < 0 or p > 60:
            return
        open_idx = pos + p
        spans, close = split_args(text, open_idx)
        if close < 0:
            return
        for a in arg_texts(text, spans)[:1]:
            if a.startswith("{"):
                pm = re.search(r"\bprefix\s*:\s*([^,}\n]+)", a)
                if pm:
                    jf.own_prefix[var] = pm.group(1).strip()
        bm = _BASEPATH_CHAIN.match(text, close + 1)
        if bm:
            spans2, close2 = split_args(text, bm.end() - 1)
            if spans2:
                jf.own_prefix[var] = text[spans2[0][0]:spans2[0][1]].strip()
            close = close2 if close2 > 0 else close
        cm = _JS_CHAIN.match(text, close + 1)
        if cm:
            self._chain(var, cm.group(1), cm.start(1), cm.end() - 1)

    # -- call chains: app.get(...).post(...), router.route('/x').get(...) ----
    def _chain(self, var: str, verb: str, verb_pos: int, open_idx: int):
        jf, text, li = self.jf, self.text, self.li
        base_expr = None
        for _ in range(64):
            spans, close = split_args(text, open_idx, limit=80_000)
            if close < 0:
                return
            a = arg_texts(text, spans)
            line = li.line(verb_pos)
            if verb == "route":
                if len(a) == 1 and _IS_STRISH.match(a[0]):
                    base_expr = a[0]
                elif len(a) >= 2 and _IS_STRISH.match(a[0]) and not _FN_START.match(a[1]) and not _ARROW.match(a[1]):
                    t = _js_target(a[1])
                    if t:
                        jf.mounts.append((var, a[0], t, line))
                elif a and a[0][:1] in "{[":
                    self._route_objects(var, spans[0])
            elif verb == "use":
                self._use(var, a, line)
            elif verb == "register":
                self._register(var, spans, a, line)
            elif verb == "prefix":
                if a:
                    jf.own_prefix.setdefault(var, a[0])
            elif verb == "on":
                if len(a) >= 3 and _IS_STRISH.match(a[1]):
                    for meth in [x.upper() for x in all_strings(a[0]) if x.upper() in _HTTP_VERBS]:
                        self._cand(var, meth, a[1], a[2:], line, verb_pos)
            else:
                meth = _JS_VERBS[verb]
                if a and _IS_STRISH.match(a[0]):
                    path_expr, rest = a[0], a[1:]
                    fs0, fs1 = first_string(a[0]) or "", (first_string(a[1]) or "") if len(a) > 1 else ""
                    if len(a) >= 3 and _IS_STRISH.match(a[1]) and not fs0.startswith(("/", "*")) and fs1.startswith("/"):
                        path_expr, rest = a[1], a[2:]
                    self._cand(var, meth, path_expr, rest, line, verb_pos)
                elif base_expr is not None:
                    self._cand(var, meth, base_expr, a, line, verb_pos, chained=True)
                elif len(a) >= 2 and _IS_IDENT.match(a[0]):
                    self._cand(var, meth, a[0], a[1:], line, verb_pos, ident=True)
            cm = _JS_CHAIN.match(text, close + 1)
            if not cm:
                return
            verb, verb_pos, open_idx = cm.group(1), cm.start(1), cm.end() - 1

    def _cand(self, var, meth, path_expr, rest, line, pos, chained=False, ident=False):
        jf = self.jf
        if not rest:
            return
        last = rest[-1]
        if not last or last[:1] in "'\"`0123456789-" or last in ("true", "false", "null", "undefined"):
            return
        if last.startswith("{") and len(rest) == 1 and not re.search(r"\bhandler\s*:", last):
            return
        handler = js_handler_name(last)
        if meth != "WS" and (any(re.search(r"\bwebsocket\s*:\s*true", x) for x in rest)
                             or re.match(r"(?:await\s+)?upgradeWebSocket\s*\(", last)):
            meth = "WS"
        for s, e, param, syn in reversed(jf.closures):
            if s <= pos < e and param == var:
                var = syn
                break
        jf.receivers.add(var)
        jf.cands.append({"var": var, "method": meth, "path": path_expr, "line": line, "handler": handler,
                         "strong": bool(_JS_STRONG.search(var.split("@")[0])), "ident": ident})

    def _use(self, var, a, line):
        if not a:
            return
        prefix_expr, rest = None, a
        if _IS_STRISH.match(a[0]):
            prefix_expr, rest = a[0], a[1:]
        elif len(a) >= 2 and _IS_IDENT.match(a[0]) and (
                re.search(r"(?i)(prefix|path|url|base|route|mount|version)$", a[0])
                or a[0] in self.jf.consts or a[0].split(".")[-1].isupper()):
            prefix_expr, rest = a[0], a[1:]
        flat = []
        for x in rest:
            flat.extend(split_top(x[1:-1]) if x.startswith("[") and x.endswith("]") else [x])
        for x in flat:
            t = _js_target(x)
            if t:
                self.jf.mounts.append((var, prefix_expr, t, line))

    def _register(self, var, spans, a, line):
        if not a:
            return
        prefix_expr = ""
        if len(a) >= 2 and a[1].startswith("{"):
            pm = re.search(r"\bprefix\s*:\s*([^,}\n]+)", a[1])
            if pm:
                prefix_expr = pm.group(1).strip()
        fm = re.match(r"^(?:async\s+)?(?:function\b[^(]*\(\s*([A-Za-z_$][\w$]*)|\(\s*([A-Za-z_$][\w$]*)[^)]*\)\s*"
                      r"(?::[^=]+?)?=>|([A-Za-z_$][\w$]*)\s*=>)", a[0])
        if fm:
            param = next(g for g in fm.groups() if g)
            s, e = spans[0]
            syn = "%s@%d" % (param, s)
            self.jf.closures.append((s, e, param, syn))
            self.jf.local_mounts.append((var, prefix_expr, syn))
            return
        t = _js_target(a[0])
        if t:
            self.jf.mounts.append((var, prefix_expr, t, line))

    def _route_objects(self, var, span):
        text = self.text
        s, e = span
        body = text[s:e].strip()
        objs = split_top(body[1:-1]) if body.startswith("[") and body.endswith("]") else [body]
        cursor = s
        for o in objs:
            if not o.startswith("{"):
                continue
            off = text.find(o[:30], cursor, e + 1)
            off = off if off >= 0 else s
            cursor = off + 1
            fields = {}
            for ent in split_top(o[1:-1] if o.endswith("}") else o[1:]):
                em = re.match(r"""['"]?([\w$]+)['"]?\s*:\s*(.+)$""", ent, re.S)
                if em:
                    fields[em.group(1)] = em.group(2).strip()
            path_expr = fields.get("url") or fields.get("path")
            if not path_expr or not _IS_STRISH.match(path_expr):
                continue
            mraw = fields.get("method", "'ANY'")
            methods = [x.upper() for x in all_strings(mraw)] or ["ANY"]
            handler = fields.get("handler")
            if handler is None and "options" in fields:
                hm = re.search(r"\bhandler\s*:\s*([^,}]+)", fields["options"])
                handler = hm.group(1) if hm else None
            for meth in methods:
                meth = "ANY" if meth in ("*", "ALL") else meth
                self._cand(var, meth, path_expr, [handler or "handler"], self.li.line(off), off)
                if handler is None:
                    self.jf.cands[-1]["handler"] = None


def js_scan_file(res: _JsResolver, ctx: _Ctx, rel: str, text: str, li: LineIndex) -> _JsFile:
    jf = _JsFile(rel)
    ext, internal = set(), set()

    def note(spec):
        r = res.resolve(rel, spec)
        if r:
            (internal if r[0] == "internal" else ext).add(r[1])
        return r
    has_imp, has_req = "import" in text, "require" in text
    for m in (_JS_IMPORT_FROM.finditer(text) if "from" in text else ()):
        note(m.group(4))
        if m.group(1) == "import":
            for local, imported in _parse_import_clause(m.group(2)).items():
                jf.bindings[local] = (m.group(4), imported)
    for rx, on in ((_JS_IMPORT_BARE, has_imp), (_JS_IMPORT_DYN, has_imp), (_JS_REQUIRE, has_req)):
        for m in (rx.finditer(text) if on else ()):
            note(m.group(2))
    if has_req or has_imp:
        for m in _JS_REQ_BIND.finditer(text):
            jf.bindings[m.group(1)] = (m.group(3), m.group(4) or "default")
        for m in _JS_REQ_DESTR.finditer(text):
            for part in m.group(1).split(","):
                pm = re.match(r"\s*([\w$]+)\s*(?::\s*([\w$]+))?\s*$", part)
                if pm:
                    jf.bindings[pm.group(2) or pm.group(1)] = (m.group(3), pm.group(1))
    if has_req and has_imp:
        for m in _JS_IMPORT_EQ.finditer(text):
            jf.bindings[m.group(1)] = (m.group(3), "default")
    for pkg in ext:
        if pkg in _JS_FW_PKG:
            jf.evidence = True
            jf.fw = jf.fw or _JS_FW_PKG[pkg]
        if pkg in _JS_FRONTEND_PKG:
            jf.frontend = True
    if re.search(r"""from\s+['"]next/(?:router|navigation|link|image)['"]""", text):
        jf.frontend = True
    ctx.add_imports(rel, ext, internal)
    _JsScanner(jf, text, li).run()
    return jf


# ════════════════════════════════════════════════════════════════════════════
# JS / TS phase 2: mount graph -> prefixes (fixed point) -> routes
# ════════════════════════════════════════════════════════════════════════════

class _JsGraph:
    def __init__(self, ctx: _Ctx, res: _JsResolver, jfiles: Dict[str, _JsFile]):
        self.ctx, self.res, self.jfiles = ctx, res, jfiles
        self._resolvers: Dict[str, Resolver] = {}
        self._pref: Dict[Tuple[str, str], Tuple[str, bool]] = {}
        self._chain: Dict[Tuple[str, str], List[Tuple[str, str, bool]]] = {}
        self.edges: List[Tuple[str, str, Optional[str], str, Optional[str]]] = []

    # -- symbol helpers ------------------------------------------------------
    def follow(self, rel: Optional[str], name: Optional[str], depth: int = 0):
        jf = self.jfiles.get(rel or "")
        if jf is None or depth > 5:
            return rel, None
        if name in (None, "default", "*"):
            ent = jf.export_map.get("default")
            if ent is None:
                v = jf.default_var
                t = jf.targets.get(v) if v else None
                if t and t[0]:
                    return self.follow(t[0], t[1], depth + 1)
                return rel, v
        else:
            ent = jf.export_map.get(name)
            if ent is None:
                return rel, name
        if ent[0] == "local":
            v = ent[1]
            t = jf.targets.get(v)
            if t and t[0]:
                return self.follow(t[0], t[1], depth + 1)
            return rel, v
        r = self.res.resolve(rel, ent[1])
        if r and r[0] == "internal":
            return self.follow(r[1], ent[2], depth + 1)
        return None, None

    def resolver(self, jf: _JsFile) -> Resolver:
        hit = self._resolvers.get(jf.rel)
        if hit:
            return hit
        jfiles = self.jfiles

        def _res(name: str, depth: int) -> Optional[str]:
            if depth > 6:
                return None
            raw = jf.consts.get(name)
            if raw is not None:
                r = static_string(raw, _res, depth)
                return r[0] if r else None
            root, dot, rest = name.partition(".")
            t = jf.targets.get(root)
            if t and t[0] in jfiles:
                tj = jfiles[t[0]]
                key = rest if t[1] in ("default", "*") else t[1] + (dot + rest if rest else "")
                if key and key in tj.consts:
                    r = static_string(tj.consts[key], self.resolver(tj), depth)
                    return r[0] if r else None
            return None
        self._resolvers[jf.rel] = _res
        return _res

    def eval_prefix(self, jf: _JsFile, expr: Optional[str]) -> Tuple[str, bool]:
        if not expr:
            return "", True
        key = (jf.rel, expr)
        hit = self._pref.get(key)
        if hit is not None:
            return hit
        r = static_string(expr, self.resolver(jf))
        if r is None:
            out = ("", False)
        else:
            val, has_lit, ok = r
            out = (val if (has_lit or ok) else "", ok)
        self._pref[key] = out
        return out

    def local_chain(self, jf: _JsFile, var: str, depth: int = 0) -> List[Tuple[str, str, bool]]:
        """[(top_var, local_prefix, ok)] walking local mounts (router.use('/x', sub)) upwards."""
        key = (jf.rel, var)
        if depth == 0 and key in self._chain:
            return self._chain[key]
        own, own_ok = self.eval_prefix(jf, jf.own_prefix.get(var))
        parents = [(p, e) for (p, e, c) in jf.local_mounts if c == var and p != var]
        if not parents or depth > 8:
            out = [(var, own, own_ok)]
        else:
            out = []
            for parent, pexpr in parents:
                pv, pok = self.eval_prefix(jf, pexpr)
                for top, lp, lok in self.local_chain(jf, parent, depth + 1):
                    out.append((top, join_path(lp, pv, own), lok and pok and own_ok))
                    if len(out) >= MAX_PREFIXES:
                        break
        if depth == 0:
            self._chain[key] = out
        return out

    # -- edges -----------------------------------------------------------------
    def add_edge(self, sj: _JsFile, src_var: str, pexpr: Optional[str], tgt, as_call: bool = False):
        kind = tgt[0]
        if kind == "var":
            v = tgt[1]
            t = sj.targets.get(v)
            if t is None and v in sj.call_alias:
                t = sj.targets.get(sj.call_alias[v])
                as_call = True
            if t is None:
                if not as_call and (v in sj.router_vars or v in sj.app_vars or v in sj.receivers
                                    or v in sj.own_prefix):
                    sj.local_mounts.append((src_var, pexpr, v))
                return
            if not t[0]:
                return
            drel, dvar = self.follow(t[0], t[1])
        elif kind == "spec":
            r = self.res.resolve(sj.rel, tgt[1])
            if not r or r[0] != "internal":
                return
            drel, dvar = self.follow(r[1], tgt[2])
        elif kind == "member":
            obj = tgt[1]
            t = sj.targets.get(obj) or sj.targets.get(sj.call_alias.get(obj, ""))
            if not t or not t[0]:
                return
            if obj in sj.call_alias:
                drel, dvar = self.follow(t[0], t[1])
                dvar = None
            else:
                drel, dvar = self.follow(t[0], tgt[2] if t[1] in ("default", "*") else t[1])
        elif kind == "call":
            t = sj.targets.get(tgt[1])
            if not t or not t[0]:
                return
            drel, dvar = self.follow(t[0], t[1])
            dvar = None
        else:
            return
        dj = self.jfiles.get(drel or "")
        if dj is None:
            return
        if as_call or (dvar is not None and not (dvar in dj.router_vars or dvar in dj.app_vars
                                                  or dvar in dj.receivers)):
            dvar = None
        self.edges.append((sj.rel, src_var, pexpr, dj.rel, dvar))

    def build(self):
        for jf in self.jfiles.values():
            for local, (spec, imported) in jf.bindings.items():
                r = self.res.resolve(jf.rel, spec)
                jf.targets[local] = ((r[1] if r and r[0] == "internal" else None), imported)
        for jf in self.jfiles.values():
            if jf.frontend:
                continue
            for parent, pexpr, tgt, _line in jf.mounts:
                self.add_edge(jf, parent, pexpr, tgt)
            for tgt, argv, _line in jf.calls:
                self.add_edge(jf, argv, "", tgt, as_call=True)
            for var in {c["var"] for c in jf.cands}:
                t = jf.targets.get(var)
                if t and t[0] and var not in jf.router_vars and var not in jf.app_vars:
                    srel, svar = self.follow(t[0], t[1])
                    if srel in self.jfiles and srel != jf.rel:
                        self.edges.append((srel, svar or var, "", jf.rel, var))

    def emit(self):
        jfiles, ctx = self.jfiles, self.ctx
        repo_fw = next((_JS_REPO_FW[d] for d in ("express", "fastify", "koa", "@koa/router", "hono", "@hapi/hapi",
                                                  "restify", "elysia") if d in self.res.deps), "express")
        gated = {r for r, jf in jfiles.items() if jf.evidence}
        fw = {r: jf.fw for r, jf in jfiles.items() if jf.fw}
        incoming: Dict[str, list] = {}
        for e in self.edges:
            incoming.setdefault(e[3], []).append(e)
        for _ in range(12):
            changed = False
            for s, _sv, _p, d, _dv in self.edges:
                if s in gated and d not in gated:
                    gated.add(d)
                    changed = True
                if s in fw and d not in fw:
                    fw[d] = fw[s]
                    changed = True
            if not changed:
                break

        def root_ok(jf):
            return bool(jf.app_vars)

        fpref: Dict[str, Dict[Optional[str], Set[Tuple[str, bool]]]] = {}

        def prefs_for(rel, top) -> Set[Tuple[str, bool]]:
            d = fpref.get(rel)
            if rel not in incoming:
                return {("", root_ok(jfiles[rel]))}
            if not d:
                return set()
            if top in d:
                return d[top]
            return d.get(None, set())

        for _ in range(14):
            changed = False
            for s, sv, pexpr, d, dv in self.edges:
                sj = jfiles.get(s)
                if sj is None:
                    continue
                pv, pok = self.eval_prefix(sj, pexpr)
                for top, lp, lok in self.local_chain(sj, sv):
                    for fp, fok in list(prefs_for(s, top)):
                        val = (join_path(fp, lp, pv), fok and lok and pok)
                        bucket = fpref.setdefault(d, {}).setdefault(dv, set())
                        if val not in bucket and len(bucket) < MAX_PREFIXES:
                            bucket.add(val)
                            changed = True
            if not changed:
                break
        unresolved_files = 0
        for jf in jfiles.values():
            if not jf.cands or is_test_path(jf.rel):
                continue
            is_gated = jf.rel in gated
            framework = fw.get(jf.rel) or repo_fw
            res = self.resolver(jf)
            any_unresolved = False
            for c in jf.cands:
                if not (is_gated or (c["strong"] and not jf.frontend)):
                    continue
                r = static_string(c["path"], res)
                if r is None:
                    continue
                val, has_lit, ok = r
                if c["ident"] and not ok:
                    continue
                if not (val == "" or val.startswith(("/", "*", "{param}"))):
                    continue
                for top, lp, lok in self.local_chain(jf, c["var"]):
                    prefs = prefs_for(jf.rel, top) or {("", False)}
                    for fp, fok in sorted(prefs):
                        ctx.add_route(framework, c["method"], join_path(fp, lp, val), jf.rel, c["line"],
                                      c["handler"], group_from_file(jf.rel), fok and lok)
                        any_unresolved = any_unresolved or not (fok and lok)
            unresolved_files += 1 if any_unresolved else 0
        if unresolved_files:
            ctx.warn("js: %d router file(s) whose mount point could not be resolved (prefixResolved=false)"
                     % unresolved_files)


# ════════════════════════════════════════════════════════════════════════════
# NestJS (+ routing-controllers) and file-system routers (Next.js, Nuxt, SvelteKit)
# ════════════════════════════════════════════════════════════════════════════

_NEST_CTRL = re.compile(r"@(Controller|JsonController)\s*\(")
_NEST_METHOD = re.compile(r"@(Get|Post|Put|Patch|Delete|Options|Head|All|Sse)\s*\(")
_NEST_PREFIX = re.compile(r"(?:\.setGlobalPrefix\s*\(|\broutePrefix\s*:)\s*(['\"`])([^'\"`]*)\1")
_DECOR_AT = re.compile(r"\s*@[A-Za-z_$][\w$.]*")
_ATTR_OPEN = re.compile(r"\s*\[")
_MEMBER_NAME = re.compile(r"[^;{}()=]*?([A-Za-z_$][\w$]*)\s*(?:<[^<>()]*(?:<[^<>()]*>[^<>()]*)*>\s*)?\(")
_CLASS_KW = re.compile(r"\bclass\s+([A-Za-z_$][\w$]*)")


def next_member_name(text: str, pos: int, brackets: bool = False) -> Optional[str]:
    """Name of the method declared after decorators/annotations (or C# [attributes]) at pos."""
    i, n = pos, len(text)
    for _ in range(40):
        m = _DECOR_AT.match(text, i)
        if m:
            i = m.end()
            j = i
            while j < n and text[j] in " \t\n":
                j += 1
            if j < n and text[j] == "(":
                _, close = split_args(text, j)
                if close < 0:
                    return None
                i = close + 1
            continue
        if brackets:
            m = _ATTR_OPEN.match(text, i)
            if m:
                _, close = split_args(text, m.end() - 1)
                if close < 0:
                    return None
                i = close + 1
                continue
        break
    m = _MEMBER_NAME.match(text, i)
    if not m or m.end() - i > 400:
        return None
    name = m.group(1)
    return None if name in ("if", "for", "while", "switch", "return", "new", "function", "fun", "catch") else name


def _nest_collect(rel: str, text: str, li: LineIndex, out: list):
    for m in _NEST_CTRL.finditer(text):
        spans, close = split_args(text, m.end() - 1)
        if close < 0:
            continue
        a = arg_texts(text, spans)
        bases = [""]
        if a:
            if a[0].startswith("{"):
                pm = re.search(r"\bpath\s*:\s*(\[[^\]]*\]|['\"`][^'\"`]*['\"`])", a[0])
                bases = (all_strings(pm.group(1)) or [""]) if pm else [""]
            elif a[0].startswith("["):
                bases = all_strings(a[0]) or [""]
            else:
                s = first_string(a[0])
                bases = [s] if s is not None else [""]
        cm = _CLASS_KW.search(text, close)
        if not cm:
            continue
        body_open = text.find("{", cm.end())
        if body_open < 0:
            continue
        _, body_close = split_args(text, body_open)
        body_close = body_close if body_close > 0 else len(text)
        for mm in _NEST_METHOD.finditer(text, body_open, body_close):
            mspans, mclose = split_args(text, mm.end() - 1)
            if mclose < 0:
                continue
            ma = arg_texts(text, mspans)
            subs = [""]
            if ma:
                if ma[0].startswith("["):
                    subs = all_strings(ma[0]) or [""]
                elif ma[0].startswith("{"):
                    pm = re.search(r"\bpath\s*:\s*(['\"`][^'\"`]*['\"`])", ma[0])
                    subs = [first_string(pm.group(1))] if pm else [""]
                else:
                    s = first_string(ma[0])
                    subs = [s] if s is not None else [""]
            verb = mm.group(1).upper()
            verb = {"ALL": "ANY", "SSE": "GET"}.get(verb, verb)
            out.append((rel, cm.group(1), bases, subs, verb, li.line(mm.start()), next_member_name(text, mclose + 1),
                        m.group(1)))


def _nest_emit(ctx: _Ctx, items: list, prefixes: List[Tuple[str, str]]):
    for rel, cls, bases, subs, verb, line, handler, kind in items:
        if is_test_path(rel):
            continue
        gp = ""
        best = -1
        for d, val in prefixes:
            if (not d or rel.startswith(d + "/")) and len(d) > best:
                gp, best = val, len(d)
        if best < 0 and len({v for _, v in prefixes}) == 1:
            gp = prefixes[0][1]
        fw = "nestjs" if kind == "Controller" else "routing-controllers"
        for b in bases[:4]:
            for s in subs[:4]:
                ctx.add_route(fw, verb, join_path(gp, b, s), rel, line, handler, strip_suffix(cls, "Controller"), True)


_NEXT_PAGES_API = re.compile(r"(?:^|/)pages/api/(.+)\.(?:js|jsx|ts|tsx|mjs|cjs)$")
_NEXT_APP_ROUTE = re.compile(r"(?:^|/)app/((?:.+/)?)route\.(?:js|jsx|ts|tsx|mjs)$")
_SVELTE_SERVER = re.compile(r"(?:^|/)src/routes/((?:.+/)?)\+server\.(?:js|ts)$")
_NUXT_SERVER = re.compile(r"(?:^|/)server/(api|routes)/(.+?)(?:\.(get|post|put|patch|delete|head|options))?"
                          r"\.(?:js|ts|mjs)$")
_ROUTE_EXPORT = re.compile(r"(?<![\w$.])export\s+(?:async\s+)?(?:function\s*\*?\s*|(?:const|let|var)\s+)"
                           r"(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b")
_ROUTE_EXPORT_LIST = re.compile(r"(?<![\w$.])export\s*\{([^{}]*)\}")


def seg_group(path: str) -> str:
    segs = [s for s in path.split("/") if s and not s.startswith("{")]
    while segs and (segs[0] == "api" or re.fullmatch(r"v\d+", segs[0])):
        segs = segs[1:]
    return segs[0] if segs else "root"


def js_path_routes(ctx: _Ctx, rel: str, text: str, li: LineIndex):
    if is_test_path(rel):
        return
    m = _NEXT_PAGES_API.search(rel)
    if m:
        segs = m.group(1).split("/")
        if segs and segs[-1] == "index":
            segs = segs[:-1]
        dm = re.search(r"(?<![\w$.])export\s+default\b|(?<![\w$.])module\s*\.\s*exports\s*=", text)
        if not dm:
            return
        path = "/api/" + "/".join(segs)
        hm = re.match(r"export\s+default\s+(?:async\s+)?(?:function\s*\*?\s*([A-Za-z_$][\w$]*)|([A-Za-z_$][\w$]*))",
                      text[dm.start(): dm.start() + 200])
        handler = (hm.group(1) or hm.group(2)) if hm else None
        if handler in ("async", "function", "class", "new"):
            handler = None
        ctx.add_route("nextjs", "ANY", path, rel, li.line(dm.start()), handler, seg_group(path), True)
        return
    m = _NEXT_APP_ROUTE.search(rel) or _SVELTE_SERVER.search(rel)
    if m:
        fw = "sveltekit" if "+server." in rel else "nextjs"
        segs = [s for s in m.group(1).split("/")
                if s and not (s.startswith("(") and s.endswith(")")) and not s.startswith("@")]
        if fw == "nextjs" and any(s.startswith("_") for s in segs):
            return
        path = "/" + "/".join(segs)
        found = [(em.group(1), em.start()) for em in _ROUTE_EXPORT.finditer(text)]
        for em in _ROUTE_EXPORT_LIST.finditer(text):
            for part in em.group(1).split(","):
                pm = re.match(r"\s*([\w$]+)(?:\s+as\s+([\w$]+))?\s*$", part)
                if pm and (pm.group(2) or pm.group(1)) in _HTTP_VERBS:
                    found.append((pm.group(2) or pm.group(1), em.start()))
        for meth, off in found:
            ctx.add_route(fw, meth, path, rel, li.line(off), meth, seg_group(path), True)
        return
    m = _NUXT_SERVER.search(rel)
    if m and re.search(r"\b(?:define(?:Cached)?EventHandler|eventHandler)\s*\(", text):
        segs = m.group(2).split("/")
        if segs and segs[-1] == "index":
            segs = segs[:-1]
        path = ("/api/" if m.group(1) == "api" else "/") + "/".join(segs)
        dm = re.search(r"(?<![\w$.])export\s+default\b", text)
        ctx.add_route("nuxt", (m.group(3) or "ANY").upper(), path, rel, li.line(dm.start()) if dm else 1, None,
                      seg_group(path), True)


def run_js(ctx: _Ctx):
    rels = [r for r in ctx.files_with(*JS_EXTS) if not r.endswith((".d.ts", ".min.js", ".bundle.js"))]
    if not rels:
        return
    res = _JsResolver(ctx)
    for dep in res.deps:
        if dep in _JS_REPO_FW:
            ctx.frameworks.add(_JS_REPO_FW[dep])
    jfiles: Dict[str, _JsFile] = {}
    nest_items: list = []
    nest_prefixes: List[Tuple[str, str]] = []
    ents: list = []
    for rel in rels:
        if ctx.over_budget():
            ctx.warn("js: time budget exhausted; remaining JS/TS files skipped")
            break
        text = ctx.read(rel, "js")
        if not text:
            continue
        if len(text) > 100_000 and text.count("\n") * 800 < len(text):
            continue  # bundled / minified output: nothing source-level worth parsing
        try:
            li = LineIndex(text)
            jfiles[rel] = js_scan_file(res, ctx, rel, text, li)
            if "@Controller" in text or "@JsonController" in text:
                _nest_collect(rel, text, li, nest_items)
            if "@WebSocketGateway" in text:
                ctx.frameworks.update(("nestjs", "nestjs-websocket"))
            for m in _NEST_PREFIX.finditer(text):
                nest_prefixes.append((posixpath.dirname(rel), m.group(2)))
            js_path_routes(ctx, rel, text, li)
            js_entities(rel, text, li, ents)
        except Exception as exc:
            ctx.warn("js: failed on %s: %s" % (rel, exc))
    try:
        g = _JsGraph(ctx, res, jfiles)
        g.build()
        g.emit()
    except Exception as exc:
        ctx.warn("js: route resolution failed: %s" % exc)
    try:
        _nest_emit(ctx, nest_items, nest_prefixes)
    except Exception as exc:
        ctx.warn("nestjs: %s" % exc)
    ctx.entities.extend(ents)


# ════════════════════════════════════════════════════════════════════════════
# Java / Kotlin: Spring, JAX-RS, Micronaut routes; JPA entities; imports
# ════════════════════════════════════════════════════════════════════════════

_J_ANN = re.compile(r"@([A-Za-z_][\w.]*)")
_J_ANN_AT = re.compile(r"\s*@([A-Za-z_][\w.]*)")
_J_PAREN = re.compile(r"\s*\(")
_J_MODS_RE = re.compile(r"\s*(?:(?:public|private|protected|static|final|abstract|synchronized|native|transient|volatile|"
                        r"strictfp|default|open|override|suspend|internal|data|sealed|inner|lateinit|const|inline|"
                        r"operator|infix|tailrec|external|enum|annotation|companion|value)\s+)*")
_J_CLASS_DECL = re.compile(r"\s*(?:(?:public|private|protected|static|final|abstract|open|internal|data|sealed|inner|"
                           r"enum|annotation|value|strictfp)\s+)*(class|interface|object|record|enum)\s+([A-Za-z_]\w*)")
_J_DECL_HEAD = re.compile(r"[^;{}()=@]*")
_J_BODY_STOP = re.compile(r"[({;]|\n\s*(?=@|(?:class|fun|val|var|object|interface|data|enum|abstract|open|private|"
                          r"public|internal|sealed)\b)")
_SPRING_VERB_ANN = {"GetMapping": "GET", "PostMapping": "POST", "PutMapping": "PUT", "PatchMapping": "PATCH",
                    "DeleteMapping": "DELETE", "RequestMapping": None}
_MICRONAUT_VERB = {"Get": "GET", "Post": "POST", "Put": "PUT", "Patch": "PATCH", "Delete": "DELETE",
                   "Head": "HEAD", "Options": "OPTIONS"}
_JAXRS_VERBS = {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"}
_J_CONST = re.compile(r"""\bString\s+([A-Z_][A-Z0-9_]*)\s*=\s*("(?:\\.|[^"\\\n])*"(?:\s*\+\s*(?:"(?:\\.|[^"\\\n])*"|"""
                      r"""[A-Z_][\w.]*))*)|\bconst\s+val\s+([A-Za-z_]\w*)\s*(?::\s*String\s*)?=\s*("(?:\\.|[^"\\\n])*")""")
_J_PACKAGE = re.compile(r"(?m)^[ \t]*package\s+([\w.]+)")
_J_IMPORT = re.compile(r"(?m)^[ \t]*import\s+(static\s+)?([\w.]+(?:\.\*)?)(?:\s+as\s+\w+)?\s*;?")
_J_TOPDECL = re.compile(r"(?m)^[ \t]*(?:(?:public|private|protected|internal|open|abstract|sealed|data|enum|annotation|final|"
                        r"inner|value|static)\s+)*(?:class|interface|object|enum|record)\s+([A-Za-z_]\w*)")


def _java_decl(text: str, j: int):
    m = _J_CLASS_DECL.match(text, j)
    if m:
        return "class", m.group(2), m.start(2)
    hm = _J_DECL_HEAD.match(text, j)
    seg, end = hm.group(0), hm.end()
    nxt = text[end:end + 1]
    km = re.search(r"\b(?:val|var)\s+([A-Za-z_]\w*)", seg)
    if km and not re.search(r"\bfun\b", seg[:km.start()]):
        return "field", km.group(1), j + km.start(1)
    if nxt == "(":
        im = re.search(r"([A-Za-z_]\w*)\s*$", seg)
        if im:
            return "method", im.group(1), j + im.start(1)
    if nxt in (";", "=", ""):
        im = re.search(r"([A-Za-z_]\w*)\s*$", seg)
        if im:
            return "field", im.group(1), j + im.start(1)
    return None, None, j


def java_blocks(text: str) -> List[dict]:
    """Annotation blocks: consecutive annotations + the declaration (class/method/field) they decorate."""
    blocks, i, n = [], 0, len(text)
    while True:
        m = _J_ANN.search(text, i)
        if not m:
            break
        j, anns = m.start(), []
        while True:
            am = _J_ANN_AT.match(text, j)
            if not am or am.group(1) == "interface":
                break
            k, arg = am.end(), ""
            pm = _J_PAREN.match(text, k)
            if pm:
                _, close = split_args(text, pm.end() - 1)
                if close < 0:
                    j = n
                    break
                arg, k = text[pm.end():close], close + 1
            anns.append((am.group(1).split(".")[-1], arg, am.start(1) - 1))
            j = _J_MODS_RE.match(text, k).end()
        if not anns:
            i = m.end()
            continue
        kind, name, pos = _java_decl(text, j) if j < n else (None, None, j)
        blocks.append({"start": anns[0][2], "anns": anns, "kind": kind, "name": name, "pos": pos, "end": j})
        i = max(j, m.end())
    return blocks


def find_body_open(text: str, pos: int, limit: int = 4000) -> int:
    i, end = pos, min(len(text), pos + limit)
    while i < end:
        m = _J_BODY_STOP.search(text, i, end)
        if not m:
            return -1
        ch = m.group()
        if ch == "{":
            return m.start()
        if ch != "(":
            return -1
        _, close = split_args(text, m.start())
        if close < 0:
            return -1
        i = close + 1
    return -1


def _java_str_values(val: str, res: Resolver) -> List[str]:
    v = (val or "").strip()
    if not v:
        return [""]
    if v.startswith(("{", "[")) or v.startswith("arrayOf("):
        inner = v[v.index("(") + 1:-1] if v.startswith("arrayOf(") else v[1:-1]
        out: List[str] = []
        for item in split_top(inner):
            out.extend(_java_str_values(item, res)[:1])
        return out or [""]
    r = static_string(v, res)
    return [r[0]] if r else [""]


def java_ann_values(argtext: str, keys: Tuple[str, ...], res: Resolver) -> List[str]:
    a = (argtext or "").strip()
    if not a:
        return [""]
    named, positional = {}, []
    for p in split_top(a):
        m = re.match(r"([A-Za-z_]\w*)\s*=\s*(.+)$", p, re.S)
        if m and not p.lstrip().startswith(('"', "'")):
            named[m.group(1)] = m.group(2).strip()
        else:
            positional.append(p)
    for k in keys:
        if k in named:
            return _java_str_values(named[k], res)
    return _java_str_values(positional[0], res) if positional else [""]


def _java_req_methods(argtext: str) -> List[str]:
    ms = [x.upper() for x in re.findall(r"RequestMethod\s*\.\s*(\w+)", argtext or "")]
    if not ms:
        mm = re.search(r"\bmethod\s*=\s*([^)]*)", argtext or "")
        if mm:
            ms = [x for x in re.findall(r"\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b", mm.group(1))]
    return ms or ["ANY"]


def flatten_body(text: str, start: int, end: int) -> str:
    """Class body with nested {...} blocks blanked (replaced by ';' + spaces)."""
    out, i = [], start
    rx = re.compile(r"[{\"']")
    while i < end:
        m = rx.search(text, i, end)
        if not m:
            out.append(text[i:end])
            break
        j = m.start()
        if m.group() in "\"'":
            sm = _SKIP_STR[m.group()].match(text, j)
            k = sm.end() if sm and sm.end() > j else j + 1
            out.append(text[i:k])
            i = k
            continue
        out.append(text[i:j])
        _, close = split_args(text, j)
        if close < 0 or close >= end:
            close = end - 1
        out.append(";" + _blank(text[j + 1:close + 1]))
        i = close + 1
    return "".join(out)


def java_members(flat: str) -> List[Tuple[List[Tuple[str, str]], str, int]]:
    """[(annotations, declaration text, offset)] for each member statement of a flattened class body."""
    out, i, n = [], 0, len(flat)
    sep = re.compile(r"[\s;,]*")
    decl_rx = re.compile(r"[^;\n]*")
    while i < n:
        i = sep.match(flat, i).end()
        if i >= n:
            break
        anns = []
        while True:
            am = _J_ANN_AT.match(flat, i)
            if not am:
                break
            k, arg = am.end(), ""
            pm = _J_PAREN.match(flat, k)
            if pm:
                _, close = split_args(flat, pm.end() - 1)
                if close < 0:
                    return out
                arg, k = flat[pm.end():close], close + 1
            anns.append((am.group(1).split(".")[-1], arg))
            i = k
        while i < n and flat[i] in " \t\n":
            i += 1
        dm = decl_rx.match(flat, i)
        out.append((anns, dm.group(0), i))
        i = dm.end() + 1
    return out


_J_FIELD = re.compile(r"^\s*((?:(?:private|protected|public|static|final|transient|volatile)\s+)*)"
                      r"([\w.<>,\[\]?\s]+?)\s+([A-Za-z_]\w*)\s*(?:=.*)?$", re.S)
_K_FIELD = re.compile(r"\b(?:val|var)\s+([A-Za-z_]\w*)\s*:\s*([^=]+?)\s*(?:=.*)?$", re.S)
_J_PRIMITIVES = {"int", "long", "short", "byte", "boolean", "double", "float", "char"}


def _jpa_entity(rel: str, text: str, li: LineIndex, blk: dict, res: Resolver, is_kt: bool) -> Optional[dict]:
    ann = {a[0]: a[1] for a in blk["anns"]}
    table = None
    for key in ("Table", "Document", "Collection"):
        if key in ann:
            v = java_ann_values(ann[key], ("name", "value", "collection"), res)[0]
            table = v or None
    table = table or snake(blk["name"])
    cols, rels = [], []
    members = []
    after = blk["pos"] + len(blk["name"] or "")
    pm = re.compile(r"\s*(?:<[^>]*>)?\s*(?:(?:private|internal|protected|public)?\s*(?:@\w+\s*)*constructor\s*)?\(").match(
        text, after)
    if is_kt and pm:
        spans, close = split_args(text, pm.end() - 1)
        for s, e in spans:
            members.extend(java_members(text[s:e]))
        after = close + 1 if close > 0 else after
    bo = find_body_open(text, after)
    if bo >= 0:
        _, bc = split_args(text, bo)
        bc = bc if bc > 0 else len(text)
        members.extend(java_members(flatten_body(text, bo + 1, bc)))
    for anns, decl, _off in members:
        names = {a[0]: a[1] for a in anns}
        if "Transient" in names or re.search(r"\b(?:static|fun|class|companion|object)\b", decl) or (
                "(" in decl.split("=")[0]):
            continue
        if is_kt or re.search(r"\b(?:val|var)\s", decl):
            fm = _K_FIELD.search(decl)
            if not fm:
                continue
            fname, ftype = fm.group(1), fm.group(2).strip()
            nullable = ftype.endswith("?")
            ftype = ftype.rstrip("?").strip()
        else:
            fm = _J_FIELD.match(decl)
            if not fm or "static" in fm.group(1):
                continue
            fname, ftype = fm.group(3), re.sub(r"\s+", "", fm.group(2))
            nullable = ftype not in _J_PRIMITIVES
        if any(k in names for k in ("NotNull", "NonNull", "NotBlank", "NotEmpty", "Id", "EmbeddedId")):
            nullable = False
        rel_kind = next((k for k in ("ManyToOne", "OneToOne", "OneToMany", "ManyToMany") if k in names), None)
        if rel_kind:
            targ = re.search(r"targetEntity\s*=\s*([\w.]+?)(?:::class|\.class)", names[rel_kind])
            inner = re.search(r"<\s*(?:[\w.]+\s*,\s*)?([\w.]+)\s*\??\s*>", ftype)
            target = (targ.group(1) if targ else (inner.group(1) if inner and rel_kind.endswith("Many") else
                                                    re.sub(r"<.*", "", ftype))).split(".")[-1]
            owning = rel_kind in ("ManyToOne", "OneToOne") and "mappedBy" not in names[rel_kind]
            if owning:
                jc = names.get("JoinColumn", "")
                cname = (java_ann_values(jc, ("name",), res)[0] if jc else "") or snake(fname) + "_id"
                if re.search(r"(?:optional\s*=\s*false|nullable\s*=\s*false)", names[rel_kind] + jc):
                    nullable = False
                cols.append({"name": cname, "type": target, "pk": "Id" in names, "fk": "@class:" + target,
                             "nullable": nullable})
                rels.append({"to": "@class:" + target, "kind": "fk", "column": cname})
            else:
                rels.append({"to": "@class:" + target, "kind": "relationship", "attr": fname})
            continue
        cname = fname
        if "Column" in names:
            cname = java_ann_values(names["Column"], ("name",), res)[0] or fname
            if re.search(r"nullable\s*=\s*false", names["Column"]):
                nullable = False
        cols.append({"name": cname, "type": ftype, "pk": "Id" in names or "EmbeddedId" in names, "fk": None,
                     "nullable": nullable})
    return {"table": table, "label": blk["name"], "file": rel, "line": li.line(blk["pos"]), "source": "jpa",
            "columns": cols, "relations": rels}


def run_java(ctx: _Ctx):
    rels = ctx.files_with(".java", ".kt")
    if not rels:
        return
    consts: Dict[str, str] = {}
    keep: List[Tuple[str, str]] = []
    pkg_of: Dict[str, str] = {}
    fqn: Dict[str, str] = {}
    pkg_files: Dict[str, List[str]] = {}
    imports_of: Dict[str, List[Tuple[bool, str]]] = {}
    for rel in rels:
        if ctx.over_budget():
            ctx.warn("java: time budget exhausted; remaining files skipped")
            break
        text = ctx.read(rel, "java")
        if not text:
            continue
        try:
            pm = _J_PACKAGE.search(text)
            pkg = pm.group(1) if pm else ""
            pkg_of[rel] = pkg
            stem = posixpath.splitext(posixpath.basename(rel))[0]
            for name in [stem] + _J_TOPDECL.findall(text):
                fqn.setdefault((pkg + "." if pkg else "") + name, rel)
            pkg_files.setdefault(pkg, []).append(rel)
            imports_of[rel] = [(bool(m.group(1)), m.group(2)) for m in _J_IMPORT.finditer(text)]
            cls = (pkg + "." if pkg else "") + stem
            for m in _J_CONST.finditer(text):
                name, val = (m.group(1), m.group(2)) if m.group(1) else (m.group(3), m.group(4))
                consts.setdefault(name, val)
                consts.setdefault(stem + "." + name, val)
                consts.setdefault(cls + "." + name, val)
            if re.search(r"@(?:\w+Mapping|Path|Controller|RestController|Entity|GET|POST|Get|Post)\b|addEndpoint\(|"
                         r"addHandler\(", text) and not is_test_path(rel):
                keep.append((rel, text))
        except Exception as exc:
            ctx.warn("java: failed on %s: %s" % (rel, exc))

    def res(name: str, depth: int) -> Optional[str]:
        raw = consts.get(name) or consts.get(".".join(name.split(".")[-2:])) or consts.get(name.split(".")[-1])
        if raw is None or depth > 5:
            return None
        r = static_string(raw, res, depth)
        return r[0] if r else None

    for rel, text in keep:
        try:
            _java_file_routes(ctx, rel, text, res)
        except Exception as exc:
            ctx.warn("java: route extraction failed on %s: %s" % (rel, exc))
    for rel, imps in imports_of.items():
        ext, internal = set(), set()
        for static, imp in imps:
            wild = imp.endswith(".*")
            name = imp[:-2] if wild else imp
            hit = None
            if wild and name in pkg_files:
                internal.update(pkg_files[name][:40])
                continue
            hit = fqn.get(name) or (fqn.get(name.rsplit(".", 1)[0]) if "." in name else None)
            if hit:
                internal.add(hit)
                continue
            segs = name.split(".")
            ext.add(segs[0] if len(segs) < 2 or segs[1][:1].isupper() else ".".join(segs[:2]))
        ctx.add_imports(rel, ext, internal)


def _java_file_routes(ctx: _Ctx, rel: str, text: str, res: Resolver):
    li = LineIndex(text)
    is_kt = rel.endswith(".kt")
    micronaut = "io.micronaut" in text
    blocks = java_blocks(text)
    classes = []
    for b in blocks:
        if b["kind"] != "class":
            continue
        names = {a[0] for a in b["anns"]}
        if "Entity" in names or ("Document" in names and "mongodb" in text):
            ent = _jpa_entity(rel, text, li, b, res, is_kt)
            if ent:
                ctx.entities.append(ent)
            continue
        bases, fw = None, None
        for an, arg, _off in b["anns"]:
            if an == "RequestMapping":
                bases, fw = java_ann_values(arg, ("value", "path"), res), "spring"
            elif an == "Path":
                bases, fw = java_ann_values(arg, ("value",), res), fw or "jax-rs"
            elif an == "Controller" and micronaut:
                bases, fw = java_ann_values(arg, ("value", "uri"), res), "micronaut"
            elif an in ("RestController", "Controller"):
                fw = fw or ("micronaut" if micronaut else "spring")
        bo = find_body_open(text, b["pos"])
        if bo < 0:
            continue
        _, bc = split_args(text, bo)
        classes.append({"name": b["name"], "bases": bases or [""], "fw": fw, "start": bo,
                        "end": bc if bc > 0 else len(text),
                        "skip": bool(names & {"FeignClient", "HttpExchange", "RegisterRestClient"})})
    for b in blocks:
        if b["kind"] != "method":
            continue
        owner = None
        for c in classes:
            if c["start"] < b["start"] < c["end"] and (owner is None or c["start"] > owner["start"]):
                owner = c
        if owner is None or owner["skip"]:
            continue
        anns = {a[0]: a[1] for a in b["anns"]}
        found = []
        for an, arg, off in b["anns"]:
            if an in _SPRING_VERB_ANN:
                meths = [_SPRING_VERB_ANN[an]] if _SPRING_VERB_ANN[an] else _java_req_methods(arg)
                found.append(("spring", meths, java_ann_values(arg, ("value", "path"), res), off))
            elif micronaut and an in _MICRONAUT_VERB:
                found.append(("micronaut", [_MICRONAUT_VERB[an]], java_ann_values(arg, ("value", "uri"), res), off))
            elif an in _JAXRS_VERBS:
                sub = java_ann_values(anns["Path"], ("value",), res) if "Path" in anns else [""]
                found.append(("jax-rs", [an], sub, off))
        group = strip_suffix(owner["name"], "Controller", "Resource", "Endpoint")
        for fw, meths, paths, off in found:
            for base in owner["bases"][:4]:
                for p in paths[:4]:
                    for meth in meths:
                        ctx.add_route(fw, meth, join_path(base, p), rel, li.line(off), b["name"], group, True)
    for m in re.finditer(r"\.\s*(addEndpoint|addHandler)\s*\(", text):
        spans, close = split_args(text, m.end() - 1)
        for s in all_strings(text[m.end():close if close > 0 else m.end() + 300])[:4]:
            if s.startswith("/"):
                ctx.add_route("spring", "WS", s, rel, li.line(m.start()), None, group_from_file(rel), True)


# ════════════════════════════════════════════════════════════════════════════
# Go: gin, echo, chi, gorilla/mux, net/http, fiber, httprouter; imports
# ════════════════════════════════════════════════════════════════════════════

_GO_IMPORT_BLOCK = re.compile(r"(?m)^[ \t]*import\s*\(([^)]*)\)")
_GO_IMPORT_ONE = re.compile(r"(?m)^[ \t]*import\s+(?:([\w.]+)\s+)?\"([^\"]+)\"")
_GO_IMPORT_LINE = re.compile(r"(?:([\w.]+)\s+)?\"([^\"]+)\"")
_GO_FUNC = re.compile(r"(?m)^func\s+(?:\(\s*(?:(\w+)\s+)?\*?\s*([\w.]+)(?:\[[^\]]*\])?\s*\)\s*)?(\w+)\s*"
                      r"(?:\[[^\]]*\])?\s*\(")
_GO_ROUTER_TYPE = re.compile(r"^\*?(?:\w+\.)?(?:Engine|RouterGroup|IRouter|IRoutes|Echo|Group|Router|Mux|App|ServeMux)$")
_GO_ROOT = re.compile(r"(\w+)\s*(?::=|=)\s*(?:gin\.(?:Default|New)|echo\.New|chi\.(?:NewRouter|NewMux)|mux\.NewRouter|"
                      r"fiber\.New|http\.NewServeMux|httprouter\.New)\s*\(")
_GO_GROUPDEF = re.compile(r"(\w+)\s*(?::=|=)\s*([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*\.\s*(Group|PathPrefix|Route|Host)\s*\("
                          r"\s*(\"(?:[^\"\\\n]|\\.)*\"|`[^`]*`|[A-Za-z_][\w.]*)")
_GO_CLOSURE = re.compile(r"([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*\.\s*(Route|Group)\s*\(\s*(?:(\"(?:[^\"\\\n]|\\.)*\"|"
                         r"`[^`]*`|[A-Za-z_][\w.]*)\s*,\s*)?func\s*\(\s*(\w+)\s+[^)]*\)\s*\{")
_GO_CALL = re.compile(r"(?<![\w.])([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*\.\s*(GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD|Any|"
                      r"Handle|HandleFunc|Get|Post|Put|Patch|Delete|Options|Head|All|Connect|Trace|Method|MethodFunc|"
                      r"Match|Add|Mount|Path|PathPrefix)\s*\(")
_GO_CHAIN = re.compile(r"\s*\.\s*(\w+)\s*\(")
_GO_CONST = re.compile(r"""(?m)^[ \t]*(?:const\s+)?([A-Za-z_]\w*)\s+(?:string\s+)?=\s*("(?:[^"\\\n]|\\.)*"|`[^`]*`)\s*$"""
                       r"""|\bconst\s+([A-Za-z_]\w*)\s*(?:string\s*)?=\s*("(?:[^"\\\n]|\\.)*")""")
_GO_FW = (("github.com/gin-gonic/gin", "gin"), ("github.com/labstack/echo", "echo"), ("github.com/go-chi/chi", "chi"),
          ("github.com/gorilla/mux", "gorilla-mux"), ("github.com/gofiber/fiber", "fiber"),
          ("github.com/julienschmidt/httprouter", "httprouter"), ("net/http", "net-http"))
_GO_VERB = {"GET": "GET", "POST": "POST", "PUT": "PUT", "PATCH": "PATCH", "DELETE": "DELETE", "OPTIONS": "OPTIONS",
            "HEAD": "HEAD", "Any": "ANY", "Get": "GET", "Post": "POST", "Put": "PUT", "Patch": "PATCH",
            "Delete": "DELETE", "Options": "OPTIONS", "Head": "HEAD", "All": "ANY", "Connect": "CONNECT",
            "Trace": "TRACE"}


def go_handler(x: str, depth: int = 0) -> Optional[str]:
    x = (x or "").strip()
    if not x or x.startswith("func") or depth > 3:
        return None
    m = re.match(r"^&?([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)$", x)
    if m:
        return m.group(1).split(".")[-1]
    m = re.match(r"^([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*\((.*)\)$", x, re.S)
    if m:
        inner = split_top(m.group(2))
        return go_handler(inner[-1], depth + 1) if inner else m.group(1).split(".")[-1]
    return None


def _go_method(expr: str) -> Optional[str]:
    s = first_string(expr)
    if s is not None:
        return s.upper()
    m = re.search(r"http\.Method(\w+)", expr or "")
    return m.group(1).upper() if m else None


class _GoFunc:
    def __init__(self, rel, name, recv, params, bs, be):
        self.rel, self.name, self.recv, self.params, self.bs, self.be = rel, name, recv, params, bs, be
        self.key = (rel, name, bs)
        self.dir = posixpath.dirname(rel)
        self.router_params = [i for i, (n, t) in enumerate(params) if n and _GO_ROUTER_TYPE.match(t.replace(" ", ""))]
        self.defs: Dict[str, List[tuple]] = {}
        self.closures: List[tuple] = []
        self.routes: List[tuple] = []
        self.mounts: List[tuple] = []


def _go_params(texts: List[str]) -> List[Tuple[str, str]]:
    out, pending = [], []
    for p in texts:
        m = re.match(r"^([A-Za-z_]\w*)\s+(.+)$", p.strip(), re.S)
        if m:
            out.extend((n, m.group(2).strip()) for n in pending)
            pending = []
            out.append((m.group(1), m.group(2).strip()))
        elif re.match(r"^[A-Za-z_]\w*$", p.strip()):
            pending.append(p.strip())
        else:
            out.append(("", p.strip()))
    out.extend(("", n) for n in pending)
    return out


def _go_body_open(text: str, i: int, limit: int = 600) -> int:
    end = min(len(text), i + limit)
    rx = re.compile(r"interface\s*\{\s*\}|struct\s*\{\s*\}|[({\n]")
    while i < end:
        m = rx.search(text, i, end)
        if not m or m.group() == "\n":
            return -1
        if m.group() == "{":
            return m.start()
        if m.group() == "(":
            _, c = split_args(text, m.start(), go_raw=True)
            if c < 0:
                return -1
            i = c + 1
            continue
        i = m.end()
    return -1


class _GoScan:
    def __init__(self, ctx: _Ctx):
        self.ctx = ctx
        self.mods: List[Tuple[str, str]] = []
        for rel in ctx.rels:
            if posixpath.basename(rel) == "go.mod":
                txt = ctx.read(rel) or ""
                m = re.search(r"(?m)^[ \t]*module\s+(\S+)", txt)
                if m:
                    d = posixpath.dirname(rel)
                    self.mods.append((d, m.group(1).strip('"')))
        self.mods.sort(key=lambda x: -len(x[1]))
        self.funcs: List[_GoFunc] = []
        self.by_name: Dict[str, List[_GoFunc]] = {}
        self.file_alias: Dict[str, Dict[str, str]] = {}
        self.file_fw: Dict[str, str] = {}
        self.consts: Dict[str, Dict[str, str]] = {}
        self.texts: Dict[str, str] = {}
        self.param_pref: Dict[tuple, Set[Tuple[str, bool]]] = {}
        self.mount_pref: Dict[tuple, Set[Tuple[str, bool]]] = {}

    def internal_dir(self, imp: str) -> Optional[str]:
        for d, mod in self.mods:
            if imp == mod or imp.startswith(mod + "/"):
                sub = imp[len(mod):].lstrip("/")
                return posixpath.normpath(posixpath.join(d, sub)) if (d or sub) else ""
        return None

    def scan_file(self, rel: str, text: str):
        imps: List[Tuple[Optional[str], str]] = []
        for bm in _GO_IMPORT_BLOCK.finditer(text):
            for lm in _GO_IMPORT_LINE.finditer(bm.group(1)):
                imps.append((lm.group(1), lm.group(2)))
        for om in _GO_IMPORT_ONE.finditer(text):
            imps.append((om.group(1), om.group(2)))
        ext, internal, alias = set(), set(), {}
        for al, path in imps:
            name = al if al and al not in ("_", ".") else path.rstrip("/").split("/")[-1]
            if re.fullmatch(r"v\d+", name) and "/" in path:
                name = path.rstrip("/").split("/")[-2]
            name = name.replace("-", "")
            d = self.internal_dir(path)
            if d is not None and d in self.ctx.dir_files:
                alias[name] = d
                internal.update(f for f in self.ctx.dir_files[d] if f.endswith(".go") and not f.endswith("_test.go"))
            else:
                ext.add(path)
                for rank, (prefix, fw) in enumerate(_GO_FW):
                    if path == prefix or path.startswith(prefix + "/"):
                        cur = self.file_fw.get(rel)
                        if cur is None or rank < [f for _, f in _GO_FW].index(cur):
                            self.file_fw[rel] = fw
            alias.setdefault(name, "")
        self.file_alias[rel] = alias
        self.ctx.add_imports(rel, ext, list(internal)[:60])
        if is_test_path(rel):
            return
        cmap = self.consts.setdefault(posixpath.dirname(rel), {})
        for m in _GO_CONST.finditer(text):
            if m.group(1):
                cmap.setdefault(m.group(1), m.group(2))
            elif m.group(3):
                cmap.setdefault(m.group(3), m.group(4))
        if not re.search(r"\.(?:GET|POST|PUT|DELETE|PATCH|Get|Post|Put|Delete|Patch|Handle|HandleFunc|Group|Route|"
                         r"Mount|Any|All|Match|Add|Method|MethodFunc|PathPrefix|Path)\s*\(", text):
            return
        self.texts[rel] = text
        for fm in _GO_FUNC.finditer(text):
            spans, close = split_args(text, fm.end() - 1, go_raw=True)
            if close < 0:
                continue
            bo = _go_body_open(text, close + 1)
            if bo < 0:
                continue
            _, bc = split_args(text, bo, go_raw=True)
            bc = bc if bc > 0 else len(text)
            f = _GoFunc(rel, fm.group(3), fm.group(2), _go_params(arg_texts(text, spans)), bo, bc)
            self._scan_body(f, text)
            self.funcs.append(f)
            self.by_name.setdefault(f.name, []).append(f)

    def _scan_body(self, f: _GoFunc, text: str):
        bs, be = f.bs, f.be
        for m in _GO_ROOT.finditer(text, bs, be):
            f.defs.setdefault(m.group(1), []).append((m.start(), None, None, "root"))
        for m in _GO_GROUPDEF.finditer(text, bs, be):
            parent = m.group(2)
            if parent.startswith(("s.", "a.", "app.", "srv.", "h.")):
                parent = parent.split(".")[-1]
            f.defs.setdefault(m.group(1), []).append((m.start(), parent, None if m.group(3) == "Host" else m.group(4),
                                                      "group"))
        for m in _GO_CLOSURE.finditer(text, bs, be):
            bo = m.end() - 1
            _, bc = split_args(text, bo, go_raw=True)
            f.closures.append((bo, bc if bc > 0 else be, m.group(4), m.group(1), m.group(3) or "", m.start()))
        f.closures.sort()
        for m in _GO_CALL.finditer(text, bs, be):
            recv, verb = m.group(1), m.group(2)
            spans, close = split_args(text, m.end() - 1, limit=80_000, go_raw=True)
            if close < 0:
                continue
            a = arg_texts(text, spans)
            if verb in ("Path", "PathPrefix"):
                chain, methods, has_handler, handler = close, [], False, None
                for _ in range(6):
                    cm = _GO_CHAIN.match(text, chain + 1)
                    if not cm:
                        break
                    cspans, cclose = split_args(text, cm.end() - 1, go_raw=True)
                    if cclose < 0:
                        break
                    ca = arg_texts(text, cspans)
                    if cm.group(1) == "Methods":
                        methods += [x.upper() for x in all_strings(" ".join(ca))]
                    elif cm.group(1) in ("Handler", "HandlerFunc"):
                        has_handler, handler = True, go_handler(ca[-1]) if ca else None
                    elif cm.group(1) == "Subrouter":
                        has_handler = False
                        break
                    chain = cclose
                if has_handler and a:
                    for meth in methods or ["ANY"]:
                        f.routes.append((recv, meth, a[0], m.start(2), handler))
                continue
            if verb == "Mount":
                if len(a) >= 2:
                    cm2 = re.match(r"^(?:([A-Za-z_]\w*)\.)?([A-Za-z_]\w*)\s*\(", a[1])
                    if cm2:
                        f.mounts.append((recv, a[0], cm2.group(1), cm2.group(2), m.start()))
                continue
            if recv.split(".")[0] == "http" and verb in ("Get", "Post", "Head"):
                continue
            if verb in ("Handle", "Method", "MethodFunc", "Add") and len(a) >= 3 and _go_method(a[0]) in (
                    _HTTP_VERBS | {"ANY", "ALL", "*"}):
                f.routes.append((recv, _go_method(a[0]), a[1], m.start(2), go_handler(a[-1])))
                continue
            if verb == "Match" and len(a) >= 3:
                meths = [x.upper() for x in all_strings(a[0])] + [x.upper() for x in re.findall(r"http\.Method(\w+)", a[0])]
                for meth in meths or ["ANY"]:
                    f.routes.append((recv, meth, a[1], m.start(2), go_handler(a[-1])))
                continue
            if len(a) < 2 or not re.match(r"""\s*(?:"|`|[A-Za-z_][\w.]*\s*(?:\+|,|$))""", a[0]):
                continue
            if verb in ("Get", "Post", "Put", "Patch", "Delete") and a[1][:1] in "\"`":
                continue
            meth = _GO_VERB.get(verb, "ANY")
            if verb in ("Handle", "HandleFunc"):
                methods = []
                chain = close
                for _ in range(6):
                    cm = _GO_CHAIN.match(text, chain + 1)
                    if not cm:
                        break
                    cspans, cclose = split_args(text, cm.end() - 1, go_raw=True)
                    if cclose < 0:
                        break
                    if cm.group(1) == "Methods":
                        ca = " ".join(arg_texts(text, cspans))
                        methods += [x.upper() for x in all_strings(ca)] + [x.upper() for x in re.findall(
                            r"http\.Method(\w+)", ca)]
                    chain = cclose
                for mm in methods or [meth]:
                    f.routes.append((recv, mm, a[0], m.start(2), go_handler(a[-1])))
                continue
            f.routes.append((recv, meth, a[0], m.start(2), go_handler(a[-1])))

    # -- prefix resolution -----------------------------------------------------
    def _resolver(self, f: _GoFunc) -> Resolver:
        consts = self.consts.get(f.dir, {})
        alias = self.file_alias.get(f.rel, {})

        def res(name: str, depth: int) -> Optional[str]:
            if depth > 5:
                return None
            raw = None
            if "." in name:
                q, _, n = name.partition(".")
                d = alias.get(q)
                if d:
                    raw = self.consts.get(d, {}).get(n)
            else:
                raw = consts.get(name)
            if raw is None:
                return None
            r = static_string(raw, res, depth)
            return r[0] if r else None
        return res

    def _eval(self, f: _GoFunc, expr: Optional[str]) -> Tuple[str, bool]:
        if not expr:
            return "", True
        r = static_string(expr, self._resolver(f))
        if r is None:
            return "", False
        return (r[0] if (r[1] or r[2]) else ""), r[2]

    def prefixes(self, f: _GoFunc, var: str, off: int, depth: int = 0) -> List[Tuple[str, bool]]:
        if depth > 12:
            return [("", False)]
        for cs, ce, param, parent, pexpr, call_off in reversed(f.closures):
            if cs <= off < ce and param == var:
                pv, pok = self._eval(f, pexpr)
                return [(join_path(p, pv), ok and pok) for p, ok in self.prefixes(f, parent, call_off, depth + 1)]
        defs = [d for d in f.defs.get(var, []) if d[0] < off]
        if defs:
            doff, parent, pexpr, kind = defs[-1]
            if kind == "root":
                mp = self.mount_pref.get(f.key)
                return sorted(mp) if mp else [("", True)]
            pv, pok = self._eval(f, pexpr)
            return [(join_path(p, pv), ok and pok) for p, ok in self.prefixes(f, parent, doff, depth + 1)][:MAX_PREFIXES]
        names = [f.params[i][0] for i in f.router_params]
        if var in names:
            pp = self.param_pref.get((f.key, var))
            return sorted(pp) if pp else [("", False)]
        return [("", True)]

    def _callees(self, caller: _GoFunc, qual: Optional[str], name: str) -> List[_GoFunc]:
        cands = self.by_name.get(name) or []
        if not cands:
            return []
        alias = self.file_alias.get(caller.rel, {})
        if qual and alias.get(qual):
            return [c for c in cands if c.dir == alias[qual]]
        if not qual:
            return [c for c in cands if c.dir == caller.dir and not c.recv]
        return [c for c in cands if c.recv][:6]

    def resolve(self):
        targets = {f.name for f in self.funcs if f.router_params}
        call_rx = re.compile(r"(?<![\w.])(?:([A-Za-z_]\w*)\.)?(%s)\s*\(" % "|".join(sorted(map(re.escape, targets)))) \
            if targets else None
        sites = []
        for g in self.funcs:
            text = self.texts[g.rel]
            if call_rx:
                for m in call_rx.finditer(text, g.bs, g.be):
                    spans, close = split_args(text, m.end() - 1, go_raw=True)
                    if close < 0:
                        continue
                    for callee in self._callees(g, m.group(1), m.group(2)):
                        if callee is not g:
                            sites.append((g, callee, arg_texts(text, spans), m.start()))
        for _ in range(10):
            changed = False
            for g, callee, args, off in sites:
                for i in callee.router_params:
                    if i >= len(args):
                        continue
                    am = re.match(r"^[&*]?([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)(?:\s*\.\s*(?:Group|PathPrefix)\s*\(\s*"
                                  r"(\"(?:[^\"\\]|\\.)*\"|`[^`]*`|[A-Za-z_][\w.]*)[^)]*\)(?:\s*\.\s*Subrouter\s*\(\s*\))?)?$",
                                  args[i].strip())
                    if not am:
                        continue
                    var = am.group(1).split(".")[-1] if am.group(1).startswith(("s.", "a.", "app.", "srv.", "h.")) \
                        else am.group(1)
                    pv, pok = self._eval(g, am.group(2))
                    bucket = self.param_pref.setdefault((callee.key, callee.params[i][0]), set())
                    for p, ok in self.prefixes(g, var, off):
                        val = (join_path(p, pv), ok and pok)
                        if val not in bucket and len(bucket) < MAX_PREFIXES:
                            bucket.add(val)
                            changed = True
            for g in self.funcs:
                for var, pexpr, qual, name, off in g.mounts:
                    pv, pok = self._eval(g, pexpr)
                    for callee in self._callees(g, qual, name):
                        bucket = self.mount_pref.setdefault(callee.key, set())
                        for p, ok in self.prefixes(g, var, off):
                            val = (join_path(p, pv), ok and pok)
                            if val not in bucket and len(bucket) < MAX_PREFIXES:
                                bucket.add(val)
                                changed = True
            if not changed:
                break

    def emit(self):
        ctx = self.ctx
        lis: Dict[str, LineIndex] = {}
        for f in self.funcs:
            if not f.routes:
                continue
            li = lis.get(f.rel) or lis.setdefault(f.rel, LineIndex(self.texts[f.rel]))
            fw = self.file_fw.get(f.rel, "net-http")
            for recv, meth, path_expr, off, handler in f.routes:
                if recv == "http":
                    fw_r = "net-http"
                else:
                    fw_r = fw
                pv, pok = self._eval(f, path_expr)
                if not pok and not pv:
                    continue
                pm = re.match(r"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|CONNECT|TRACE)\s+(\S.*)$", pv)
                if pm:
                    meth, pv = pm.group(1), pm.group(2)
                if pv and not pv.startswith("/") and "/" in pv:
                    pv = pv[pv.index("/"):]
                if pv and not pv.startswith(("/", "*", "{")):
                    continue
                var = recv.split(".")[-1] if recv.startswith(("s.", "a.", "app.", "srv.", "h.")) else recv
                for p, ok in self.prefixes(f, var, off):
                    ctx.add_route(fw_r, meth, join_path(p, pv), f.rel, li.line(off), handler,
                                  group_from_file(f.rel), ok and pok)


def run_go(ctx: _Ctx):
    rels = ctx.files_with(".go")
    if not rels:
        return
    g = _GoScan(ctx)
    for rel in rels:
        if ctx.over_budget():
            ctx.warn("go: time budget exhausted; remaining files skipped")
            break
        text = ctx.read(rel, "go")
        if not text:
            continue
        try:
            g.scan_file(rel, text)
        except Exception as exc:
            ctx.warn("go: failed on %s: %s" % (rel, exc))
    try:
        g.resolve()
        g.emit()
    except Exception as exc:
        ctx.warn("go: route resolution failed: %s" % exc)


# ════════════════════════════════════════════════════════════════════════════
# Ruby on Rails: config/routes.rb (+ draw files); Ruby imports
# ════════════════════════════════════════════════════════════════════════════

_RB_OPEN = re.compile(r"\bdo\s*(?:\|[^|]*\|)?\s*$")
_RB_STD = [("index", "GET", ""), ("new", "GET", "/new"), ("create", "POST", ""), ("show", "GET", "/:id"),
           ("edit", "GET", "/:id/edit"), ("update", "PATCH", "/:id"), ("destroy", "DELETE", "/:id")]
_RB_STD_ONE = [("new", "GET", "/new"), ("create", "POST", ""), ("show", "GET", ""), ("edit", "GET", "/edit"),
               ("update", "PATCH", ""), ("destroy", "DELETE", "")]
_RB_VERBS = {"get", "post", "put", "patch", "delete", "match", "options", "head"}


def _rb_val(v: Optional[str]) -> Optional[str]:
    if v is None:
        return None
    m = re.match(r"""^\s*(?:'([^']*)'|"([^"]*)"|:(\w+[?!]?)|:"([^"]*)"|(\w+))\s*$""", v)
    return next((g for g in m.groups() if g is not None), None) if m else None


def _rb_list(v: Optional[str]) -> List[str]:
    v = (v or "").strip()
    m = re.match(r"^%[iwIW][\[(](.*)[\])]$", v, re.S)
    if m:
        return m.group(1).split()
    if v.startswith("[") and v.endswith("]"):
        return [x for x in (_rb_val(p) for p in split_top(v[1:-1])) if x]
    x = _rb_val(v)
    return [x] if x else []


def _rb_args(s: str):
    positional, opts = [], {}
    for part in split_top(s):
        m = re.match(r"^(\w+):\s+(.+)$", part, re.S) or re.match(r"^(\w+):(?!:)(\S.*)$", part, re.S) \
            or re.match(r"^:(\w+)\s*=>\s*(.+)$", part, re.S)
        if m:
            opts[m.group(1)] = m.group(2).strip()
            continue
        m = re.match(r"^(.+?)\s*=>\s*(.+)$", part, re.S)
        if m:
            positional.append(m.group(1).strip())
            opts["to"] = m.group(2).strip()
            continue
        positional.append(part.strip())
    return positional, opts


def _rails_prefix(stack: List[dict]) -> str:
    parts: List[tuple] = []
    for fr in stack:
        k = fr.get("kind")
        if k in ("member", "collection"):
            for j in range(len(parts) - 1, -1, -1):
                if parts[j][0] == "res":
                    r = parts[j][1]
                    parts[j] = ("p", r["base"] + ("/:" + r["param"] if k == "member" and not r["one"] else ""))
                    break
        elif k == "res":
            parts.append(("res", fr))
        elif fr.get("path"):
            parts.append(("p", fr["path"]))
    out = []
    for kind, v in parts:
        if kind == "res":
            out.append(v["base"] if v["one"] else v["base"] + "/:" + singular(v["name"]) + "_" + v["param"])
        else:
            out.append(v)
    return join_path(*out)


def _rails_path(p: str) -> str:
    p = re.sub(r"\(\.?:format\)", "", p or "")
    return p.replace("(", "").replace(")", "")


def _rails_parse(ctx: _Ctx, rel: str, text: str, base: List[dict], resolved: bool, seen: Set[str]):
    stack = list(base)
    for idx, raw in enumerate(text.split("\n")):
        line = idx + 1
        s = raw.strip()
        if not s:
            continue
        if re.match(r"^end\b", s):
            if len(stack) > len(base):
                stack.pop()
            continue
        opens = bool(_RB_OPEN.search(s)) and not re.search(r"\bend\s*$", s)
        m = re.match(r"^([a-z_]+[!?]?)(.*)$", s)
        if not m:
            if opens:
                stack.append({"kind": "neutral"})
            continue
        kw, rest = m.group(1), m.group(2)
        rest = re.sub(r"\s*\bdo\s*(?:\|[^|]*\|)?\s*$", "", rest).strip()
        if rest.startswith("(") and rest.endswith(")"):
            rest = rest[1:-1]
        pos, opts = _rb_args(rest)
        skip = any(fr.get("skip") for fr in stack)
        module = "/".join(fr["module"] for fr in stack if fr.get("module"))
        frame: Optional[dict] = None
        if kw == "namespace" and pos:
            name = _rb_val(pos[0])
            frame = {"kind": "ns", "path": _rb_val(opts["path"]) if "path" in opts else name,
                     "module": _rb_val(opts["module"]) if "module" in opts else name}
        elif kw == "scope":
            path = _rb_val(pos[0]) if pos else _rb_val(opts.get("path"))
            frame = {"kind": "scope", "path": path, "module": _rb_val(opts.get("module"))}
        elif kw in ("resources", "resource"):
            one = kw == "resource"
            names = [x for x in (_rb_val(p) for p in pos) if x]
            only, exc = set(_rb_list(opts.get("only"))), set(_rb_list(opts.get("except")))
            param = _rb_val(opts.get("param")) or "id"
            for name in names:
                base_seg = _rb_val(opts.get("path")) or name
                ctrl = _rb_val(opts.get("controller")) or (plural(name) if one else name)
                ctrl_full = (module + "/" + ctrl) if module else ctrl
                prefix = _rails_prefix(stack)
                if skip:
                    continue
                for action, meth, suffix in (_RB_STD_ONE if one else _RB_STD):
                    if (only and action not in only) or action in exc:
                        continue
                    ctx.add_route("rails", meth, join_path(prefix, base_seg, suffix.replace(":id", ":" + param)), rel,
                                  line, "%s#%s" % (ctrl_full, action), ctrl.split("/")[-1], resolved)
            if names:
                name = names[-1]
                frame = {"kind": "res", "name": name, "base": _rb_val(opts.get("path")) or name, "param": param,
                         "one": one, "ctrl": (module + "/" if module else "") + (
                             _rb_val(opts.get("controller")) or (plural(name) if one else name))}
        elif kw in ("member", "collection"):
            frame = {"kind": kw}
        elif kw in _RB_VERBS or kw == "root":
            if skip:
                continue
            if kw == "root":
                path_raw, meths = "/", ["GET"]
                to = _rb_val(opts.get("to")) or (_rb_val(pos[0]) if pos else None)
            else:
                path_raw = _rb_val(pos[0]) if pos else None
                if path_raw is None:
                    continue
                to = _rb_val(opts.get("to"))
                meths = [kw.upper()]
                if kw == "match":
                    via = _rb_list(opts.get("via"))
                    meths = ["ANY"] if (not via or "all" in via) else [v.upper() for v in via]
            on = _rb_val(opts.get("on"))
            st = stack + ([{"kind": on}] if on in ("member", "collection") else [])
            res_fr = next((fr for fr in reversed(stack) if fr.get("kind") == "res"), None)
            ctrl_fr = next((fr for fr in reversed(stack) if fr.get("ctrl")), None)
            handler = None
            if to and "#" in to:
                c, _, a = to.partition("#")
                handler = "%s#%s" % ((module + "/" + c) if module and not c.startswith("/") else c.lstrip("/"), a)
            elif to:
                handler = to
            elif _rb_val(opts.get("controller")) or ctrl_fr:
                c = _rb_val(opts.get("controller"))
                c = ((module + "/" + c) if module else c) if c else ctrl_fr["ctrl"]
                handler = "%s#%s" % (c, _rb_val(opts.get("action")) or re.sub(r"\W", "_", path_raw.strip("/")) or "index")
            group = (handler.split("#")[0].split("/")[-1] if handler and "#" in handler
                     else (res_fr["name"] if res_fr else "routes"))
            for meth in meths:
                ctx.add_route("rails", meth, join_path(_rails_prefix(st), _rails_path(path_raw)), rel, line, handler,
                              group, resolved)
        elif kw == "mount" and not skip:
            target = opts.get("at") or opts.get("to")
            path = _rb_val(target) if target else None
            app = (pos[0] if pos else "").strip()
            if path:
                ctx.add_route("rails", "ANY", join_path(_rails_prefix(stack), path), rel, line, app or None,
                              "mounts", resolved)
        elif kw == "draw" and pos:
            name = _rb_val(pos[0])
            cand = posixpath.join(posixpath.dirname(rel), "routes", "%s.rb" % name)
            if cand in ctx.relset and cand not in seen:
                seen.add(cand)
                sub = ctx.read(cand, "ruby")
                if sub:
                    _rails_parse(ctx, cand, sub, stack, resolved, seen)
        elif kw == "concern":
            frame = {"kind": "neutral", "skip": True}
        elif kw == "controller" and pos:
            c = _rb_val(pos[0])
            frame = {"kind": "neutral", "ctrl": (module + "/" + c) if (module and c) else c}
        if opens:
            stack.append(frame or {"kind": "neutral"})


def run_ruby(ctx: _Ctx):
    rels = ctx.files_with(".rb")
    if not rels:
        return
    route_files = [r for r in rels if r.endswith("config/routes.rb")]
    seen: Set[str] = set(route_files)
    for rel in route_files:
        text = ctx.read(rel, "ruby")
        if not text:
            continue
        try:
            resolved = "Engine.routes.draw" not in text
            _rails_parse(ctx, rel, text, [], resolved, seen)
        except Exception as exc:
            ctx.warn("rails: failed on %s: %s" % (rel, exc))
    for rel in rels:
        if re.search(r"(?:^|/)config/routes/[^/]+\.rb$", rel) and rel not in seen:
            text = ctx.read(rel, "ruby")
            if text:
                try:
                    _rails_parse(ctx, rel, text, [], False, seen)
                except Exception as exc:
                    ctx.warn("rails: failed on %s: %s" % (rel, exc))
    for rel in rels:
        if ctx.over_budget():
            break
        text = ctx.read(rel, "ruby")
        if not text:
            continue
        try:
            ext, internal = set(), set()
            for m in re.finditer(r"""(?m)^[ \t]*(require|require_relative|load)\s*\(?\s*['"]([^'"]+)['"]""", text):
                if m.group(1) == "require_relative" or m.group(2).startswith("."):
                    base = posixpath.normpath(posixpath.join(posixpath.dirname(rel), m.group(2)))
                    for cand in (base, base + ".rb"):
                        if cand in ctx.relset:
                            internal.add(cand)
                            break
                else:
                    ext.add(m.group(2).split("/")[0])
            ctx.add_imports(rel, ext, internal)
            if rel.endswith("db/schema.rb"):
                rails_schema_entities(ctx, rel, text)
        except Exception as exc:
            ctx.warn("ruby: failed on %s: %s" % (rel, exc))


# ════════════════════════════════════════════════════════════════════════════
# Laravel / Lumen: routes/*.php; PHP imports (composer PSR-4)
# ════════════════════════════════════════════════════════════════════════════

_LV_RECV = r"(?:Route::|\$router\s*->\s*|\$app\s*->\s*(?:router\s*->\s*)?|\$route\s*->\s*)"
_LV_CHAIN = r"((?:[A-Za-z_]\w*\s*\((?:[^()]|\([^()]*\))*\)\s*->\s*)*)"
_LV_GROUP = re.compile(_LV_RECV + _LV_CHAIN + r"group\s*\(", re.S)
_LV_ROUTE = re.compile(_LV_RECV + _LV_CHAIN + r"(get|post|put|patch|delete|options|any|match|view|redirect|"
                       r"permanentRedirect|resource|apiResource|resources|apiResources|singleton|apiSingleton)\s*\(",
                       re.S)
_LV_RES = [("index", "GET", ""), ("create", "GET", "/create"), ("store", "POST", ""), ("show", "GET", "/{p}"),
           ("edit", "GET", "/{p}/edit"), ("update", "PUT", "/{p}"), ("destroy", "DELETE", "/{p}")]
_LV_ONE = [("show", "GET", ""), ("edit", "GET", "/edit"), ("update", "PUT", "")]


def _php_str(x: str) -> Optional[str]:
    r = static_string(x, None, php_concat=True)
    return r[0] if r and r[1] else None


def _lv_class(x: str) -> Optional[str]:
    m = re.match(r"^\\?([\w\\]+)::class$", (x or "").strip())
    if m:
        return m.group(1).split("\\")[-1]
    s = _php_str(x or "")
    return s.split("\\")[-1] if s else None


def _lv_handler(x: str, gctrl: Optional[str]) -> Optional[str]:
    x = (x or "").strip()
    m = re.match(r"^\[\s*\\?([\w\\]+)::class\s*,\s*['\"](\w+)['\"]\s*\]$", x)
    if m:
        return "%s@%s" % (m.group(1).split("\\")[-1], m.group(2))
    m = re.match(r"^['\"]\\?([\w\\]+)@(\w+)['\"]$", x)
    if m:
        return "%s@%s" % (m.group(1).split("\\")[-1], m.group(2))
    m = re.match(r"^\\?([\w\\]+)::class$", x)
    if m:
        return m.group(1).split("\\")[-1]
    m = re.match(r"^['\"](\w+)['\"]$", x)
    if m and gctrl:
        return "%s@%s" % (gctrl, m.group(1))
    m = re.search(r"['\"]uses['\"]\s*=>\s*['\"]\\?([\w\\]+@\w+)['\"]", x)
    if m:
        return m.group(1).split("\\")[-1]
    return None


def _lv_file(ctx: _Ctx, rel: str, text: str, file_prefix: str, fw: str):
    li = LineIndex(text)
    groups = []
    for m in _LV_GROUP.finditer(text):
        spans, close = split_args(text, m.end() - 1)
        if close < 0 or not spans:
            continue
        a = arg_texts(text, spans)
        chain, attrs = m.group(1) or "", a[0] if len(a) >= 2 and a[0].startswith("[") else ""
        prefix = None
        pm = re.search(r"\bprefix\s*\(\s*([^()]+?)\s*\)", chain)
        if pm:
            prefix = _php_str(pm.group(1))
        pm = re.search(r"['\"]prefix['\"]\s*=>\s*(['\"][^'\"]*['\"])", attrs)
        if pm:
            prefix = _php_str(pm.group(1))
        cm = re.search(r"\bcontroller\s*\(\s*\\?([\w\\]+)::class", chain) or re.search(
            r"['\"]controller['\"]\s*=>\s*\\?([\w\\]+)::class", attrs)
        cs, ce = spans[-1]
        bo = text.find("{", cs, ce)
        if bo >= 0:
            _, bc = split_args(text, bo)
            cs, ce = bo, (bc if bc > 0 else ce)
        groups.append((cs, ce, prefix or "", cm.group(1).split("\\")[-1] if cm else None))
    groups.sort()
    for m in _LV_ROUTE.finditer(text):
        chain, verb = m.group(1) or "", m.group(2)
        spans, close = split_args(text, m.end() - 1)
        if close < 0 or not spans:
            continue
        a = arg_texts(text, spans)
        off = m.start()
        semi = text.find(";", close)
        tail = text[close + 1: semi if semi > 0 else close + 400]
        enclosing = [g for g in groups if g[0] < off < g[1]]
        gprefix = join_path(*[g[2] for g in enclosing])
        gctrl = next((g[3] for g in reversed(enclosing) if g[3]), None)
        cm = re.search(r"\bcontroller\s*\(\s*\\?([\w\\]+)::class", chain)
        if cm:
            gctrl = cm.group(1).split("\\")[-1]
        pm = re.search(r"\bprefix\s*\(\s*([^()]+?)\s*\)", chain)
        cprefix = _php_str(pm.group(1)) if pm else ""
        base = join_path(file_prefix, gprefix, cprefix or "")
        line = li.line(off)
        v = verb.lower()
        if v in ("get", "post", "put", "patch", "delete", "options", "any", "view", "redirect", "permanentredirect"):
            path = _php_str(a[0])
            if path is None:
                continue
            meth = {"any": "ANY", "view": "GET", "redirect": "ANY", "permanentredirect": "ANY"}.get(v, v.upper())
            handler = _lv_handler(a[1], gctrl) if len(a) > 1 and v not in ("view", "redirect", "permanentredirect") \
                else None
            group = strip_suffix(handler.split("@")[0], "Controller") if handler else group_from_file(rel)
            ctx.add_route(fw, meth, join_path(base, path), rel, line, handler, group, True)
        elif v == "match" and len(a) >= 2:
            path = _php_str(a[1])
            if path is None:
                continue
            handler = _lv_handler(a[2], gctrl) if len(a) > 2 else None
            for meth in [x.upper() for x in all_strings(a[0])] or ["ANY"]:
                ctx.add_route(fw, meth, join_path(base, path), rel, line, handler,
                              strip_suffix(handler.split("@")[0], "Controller") if handler else group_from_file(rel), True)
        elif v in ("resource", "apiresource", "singleton", "apisingleton") and a:
            name = _php_str(a[0])
            if not name:
                continue
            ctrl = _lv_class(a[1]) if len(a) > 1 else None
            only = set(all_strings(re.search(r"->\s*only\s*\(([^)]*)\)", tail).group(1))) if re.search(
                r"->\s*only\s*\(", tail) else set()
            exc = set(all_strings(re.search(r"->\s*except\s*\(([^)]*)\)", tail).group(1))) if re.search(
                r"->\s*except\s*\(", tail) else set()
            segs = [s for s in name.strip("/").split(".") if s]
            path_base = "/".join([s + "/{" + singular(s).replace("-", "_") + "}" for s in segs[:-1]] + segs[-1:])
            param = singular(segs[-1]).replace("-", "_") if segs else "id"
            table = _LV_ONE if v.endswith("singleton") else _LV_RES
            for action, meth, suffix in table:
                if v.startswith("api") and action in ("create", "edit"):
                    continue
                if (only and action not in only) or action in exc:
                    continue
                ctx.add_route(fw, meth, join_path(base, path_base, suffix.replace("{p}", "{" + param + "}")), rel, line,
                              ("%s@%s" % (ctrl, action)) if ctrl else action,
                              strip_suffix(ctrl, "Controller") if ctrl else segs[-1], True)
        elif v in ("resources", "apiresources") and a and a[0].startswith("["):
            for em in re.finditer(r"['\"]([\w.\-/]+)['\"]\s*=>\s*\\?([\w\\]+)::class", a[0]):
                ctrl = em.group(2).split("\\")[-1]
                name = em.group(1).strip("/")
                for action, meth, suffix in _LV_RES:
                    if v.startswith("api") and action in ("create", "edit"):
                        continue
                    ctx.add_route(fw, meth, join_path(base, name, suffix.replace("{p}", "{" + singular(name) + "}")),
                                  rel, line, "%s@%s" % (ctrl, action), strip_suffix(ctrl, "Controller"), True)


def run_php(ctx: _Ctx):
    rels = ctx.files_with(".php")
    if not rels:
        return
    psr4: List[Tuple[str, str]] = []
    for rel in ctx.rels:
        if posixpath.basename(rel) == "composer.json":
            data = load_json_loose(ctx.read(rel))
            if not isinstance(data, dict):
                continue
            for sect in ("autoload", "autoload-dev"):
                ps = (data.get(sect) or {}).get("psr-4") if isinstance(data.get(sect), dict) else None
                if isinstance(ps, dict):
                    for ns, dirs in ps.items():
                        for d in (dirs if isinstance(dirs, list) else [dirs]):
                            if isinstance(d, str):
                                psr4.append((ns.strip("\\"), posixpath.normpath(posixpath.join(
                                    posixpath.dirname(rel), d))))
    psr4.sort(key=lambda x: -len(x[0]))
    prefixes = {"api": "api"}
    for rel in ("bootstrap/app.php", "app/Providers/RouteServiceProvider.php"):
        if rel in ctx.relset:
            t = ctx.read(rel, "php") or ""
            m = re.search(r"apiPrefix\s*:\s*['\"]([^'\"]*)['\"]", t)
            if m:
                prefixes["api"] = m.group(1)
            for m in re.finditer(r"prefix\s*\(\s*['\"]([^'\"]*)['\"]\s*\)(?:(?!;).)*?group\s*\(\s*base_path\s*\(\s*"
                                 r"['\"]routes/([\w\-]+)\.php['\"]", t, re.S):
                prefixes[m.group(2)] = m.group(1)
    for rel in rels:
        if ctx.over_budget():
            ctx.warn("php: time budget exhausted; remaining files skipped")
            break
        text = ctx.read(rel, "php")
        if not text:
            continue
        try:
            ext, internal = set(), set()
            for m in re.finditer(r"(?m)^[ \t]*use\s+(?:function\s+|const\s+)?\\?([\w\\]+)(?:\s*\\\{([^}]*)\})?", text):
                names = [m.group(1) + "\\" + x.strip().split(" ")[0] for x in m.group(2).split(",")] if m.group(2) \
                    else [m.group(1)]
                for name in names:
                    hit = None
                    for ns, d in psr4:
                        if name == ns or name.startswith(ns + "\\"):
                            cand = posixpath.join(d, name[len(ns):].strip("\\").replace("\\", "/") + ".php")
                            cand = posixpath.normpath(cand)
                            if cand in ctx.relset:
                                hit = cand
                                break
                    if hit:
                        internal.add(hit)
                    elif "\\" in name:
                        ext.add("\\".join(name.split("\\")[:2]))
            ctx.add_imports(rel, ext, internal)
            if re.search(r"(?i)(?:^|/)routes/[^/]+\.php$", rel) and not is_test_path(rel) and (
                    "Route::" in text or "$router->" in text or "$app->" in text):
                stem = posixpath.splitext(posixpath.basename(rel))[0]
                if stem in ("channels", "console"):
                    continue
                fw = "lumen" if ("$router->" in text and "Route::" not in text) else "laravel"
                _lv_file(ctx, rel, text, prefixes.get(stem, ""), fw)
            if "Schema::create" in text and "/migrations/" in "/" + rel:
                laravel_migration_entities(ctx, rel, text)
        except Exception as exc:
            ctx.warn("php: failed on %s: %s" % (rel, exc))


# ════════════════════════════════════════════════════════════════════════════
# ASP.NET Core: attribute-routed controllers, minimal APIs; C# imports
# ════════════════════════════════════════════════════════════════════════════

_CS_ATTR_START = re.compile(r"(?m)^[ \t]*\[(?!\s*\])")
_CS_ATTR = re.compile(r"\s*\[")
_CS_CLASS = re.compile(r"\s*(?:(?:public|private|protected|internal|static|sealed|abstract|partial|file|unsafe|new|"
                       r"readonly)\s+)*(class|record|struct|interface)\s+([A-Za-z_]\w*)")
_CS_HTTP = {"HttpGet": "GET", "HttpPost": "POST", "HttpPut": "PUT", "HttpPatch": "PATCH", "HttpDelete": "DELETE",
            "HttpHead": "HEAD", "HttpOptions": "OPTIONS"}
_CS_MAPGROUP = re.compile(r"(?:var|RouteGroupBuilder|IEndpointRouteBuilder)\s+(\w+)\s*=\s*([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)"
                          r"\s*\.\s*MapGroup\s*\(\s*([^,)]+)")
_CS_MAP = re.compile(r"(?<![\w.])([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*\.\s*Map(Get|Post|Put|Patch|Delete|Methods|Hub|)"
                     r"\s*(?:<\s*([\w.]+)\s*>)?\s*\(")
_CS_EXT = re.compile(r"static\s+[\w<>.,\s?]+?\s+(\w+)\s*\(\s*this\s+(?:IEndpointRouteBuilder|RouteGroupBuilder|"
                     r"WebApplication|IApplicationBuilder)\s+(\w+)")


def _cs_str(x: str) -> Optional[str]:
    x = (x or "").strip()
    x = re.sub(r"^\$?@\$?(?=\")", "", x)
    if x.startswith("$"):
        x = x[1:]
    r = static_string(x, None)
    return r[0] if r and r[1] else None


def cs_blocks(text: str) -> List[dict]:
    blocks, i, n = [], 0, len(text)
    while True:
        m = _CS_ATTR_START.search(text, i)
        if not m:
            break
        j, attrs = m.end() - 1, []
        while True:
            am = _CS_ATTR.match(text, j)
            if not am:
                break
            spans, close = split_args(text, am.end() - 1)
            if close < 0:
                j = n
                break
            for s, e in spans:
                at = text[s:e].strip()
                nm = re.match(r"^(?:\w+\s*:\s*)?([A-Za-z_][\w.]*)\s*(?:\((.*)\))?$", at, re.S)
                if nm:
                    attrs.append((strip_suffix(nm.group(1).split(".")[-1], "Attribute"), nm.group(2) or "", s))
            j = close + 1
        if not attrs:
            i = m.end()
            continue
        cm = _CS_CLASS.match(text, j)
        if cm:
            blocks.append({"kind": "class", "name": cm.group(2), "pos": cm.start(2), "attrs": attrs, "start": m.start()})
        else:
            name = next_member_name(text, j)
            if name:
                blocks.append({"kind": "method", "name": name, "pos": j, "attrs": attrs, "start": m.start()})
        i = max(j, m.end())
    return blocks


def _cs_template(args: str) -> Optional[str]:
    if not args.strip():
        return None
    for p in split_top(args):
        nm = re.match(r"^(\w+)\s*[:=]\s*(.+)$", p, re.S)
        if nm and nm.group(1) not in ("template",):
            continue
        val = nm.group(2) if nm else p
        s = _cs_str(val)
        if s is not None:
            return s
    return None


def _cs_controllers(ctx: _Ctx, rel: str, text: str, li: LineIndex):
    blocks = cs_blocks(text)
    classes = []
    for b in blocks:
        if b["kind"] != "class":
            continue
        names = {a[0] for a in b["attrs"]}
        is_ctrl = b["name"].endswith("Controller") or "ApiController" in names or "Route" in names
        if not is_ctrl:
            continue
        routes = [t for (an, args, _s) in b["attrs"] if an in ("Route", "RoutePrefix")
                  for t in [_cs_template(args)] if t is not None] or [""]
        area = next((_cs_template(args) for an, args, _s in b["attrs"] if an == "Area"), None)
        bo = find_body_open(text, b["pos"])
        if bo < 0:
            continue
        _, bc = split_args(text, bo)
        classes.append({"name": b["name"], "routes": routes, "area": area, "start": bo, "end": bc if bc > 0 else len(text)})
    for b in blocks:
        if b["kind"] != "method":
            continue
        owner = None
        for c in classes:
            if c["start"] < b["start"] < c["end"] and (owner is None or c["start"] > owner["start"]):
                owner = c
        if owner is None:
            continue
        verbs, method_routes = [], []
        for an, args, _s in b["attrs"]:
            if an in _CS_HTTP:
                verbs.append((_CS_HTTP[an], _cs_template(args)))
            elif an == "AcceptVerbs":
                for v in all_strings(args):
                    verbs.append((v.upper(), None))
            elif an == "Route":
                t = _cs_template(args)
                if t is not None:
                    method_routes.append(t)
        if not verbs and not method_routes:
            continue
        if not verbs:
            verbs = [("ANY", None)]
        cname = strip_suffix(owner["name"], "Controller")
        for meth, tmpl in verbs:
            templates = [tmpl] if tmpl is not None else (method_routes or [""])
            for t in templates[:4]:
                for base in owner["routes"][:4]:
                    if t.startswith(("/", "~/")):
                        full = t.lstrip("~")
                    else:
                        full = join_path(base, t)
                    full = full.replace("[controller]", cname).replace("[action]", b["name"]).replace(
                        "[area]", owner["area"] or "")
                    ctx.add_route("aspnetcore", meth, full, rel, li.line(b["start"]), b["name"], cname, True)


class _CsMinimal:
    def __init__(self, ctx: _Ctx):
        self.ctx = ctx
        self.files: List[Tuple[str, str, LineIndex]] = []
        self.ext_defs: Dict[str, List[tuple]] = {}
        self.ext_pref: Dict[Tuple[str, str], Set[Tuple[str, bool]]] = {}
        self.groups: Dict[str, Dict[str, Tuple[str, str]]] = {}

    def add(self, rel: str, text: str, li: LineIndex):
        self.files.append((rel, text, li))
        g = self.groups.setdefault(rel, {})
        for m in _CS_MAPGROUP.finditer(text):
            g.setdefault(m.group(1), (m.group(2).split(".")[-1], m.group(3)))
        for m in _CS_EXT.finditer(text):
            bo = find_body_open(text, m.end())
            if bo < 0:
                continue
            _, bc = split_args(text, bo)
            self.ext_defs.setdefault(m.group(1), []).append((rel, m.group(2), bo, bc if bc > 0 else len(text)))

    def prefixes(self, rel: str, var: str, off: int, depth: int = 0) -> List[Tuple[str, bool]]:
        if depth > 8:
            return [("", False)]
        for name, defs in self.ext_defs.items():
            for drel, param, bs, be in defs:
                if drel == rel and param == var and bs <= off < be:
                    pp = self.ext_pref.get((rel, name))
                    return sorted(pp) if pp else [("", False)]
        g = self.groups.get(rel, {}).get(var)
        if g:
            parent, pexpr = g
            pv = _cs_str(pexpr)
            return [(join_path(p, pv or ""), ok and pv is not None) for p, ok in self.prefixes(rel, parent, off, depth + 1)]
        return [("", True)]

    def resolve(self):
        if not self.ext_defs:
            return
        rx = re.compile(r"([A-Za-z_]\w*)((?:\s*\.\s*MapGroup\s*\(\s*\"[^\"]*\"\s*\)(?:\s*\.\s*\w+\([^()]*\))*)?)\s*\.\s*"
                        r"(%s)\s*\(" % "|".join(map(re.escape, self.ext_defs)))
        for _ in range(4):
            changed = False
            for rel, text, _li in self.files:
                for m in rx.finditer(text):
                    inline = re.findall(r"MapGroup\s*\(\s*(\"[^\"]*\")", m.group(2) or "")
                    extra = join_path(*[_cs_str(x) or "" for x in inline])
                    for drel, _param, _bs, _be in self.ext_defs[m.group(3)]:
                        bucket = self.ext_pref.setdefault((drel, m.group(3)), set())
                        for p, ok in self.prefixes(rel, m.group(1), m.start()):
                            val = (join_path(p, extra), ok)
                            if val not in bucket and len(bucket) < MAX_PREFIXES:
                                bucket.add(val)
                                changed = True
            if not changed:
                break

    def emit(self):
        for rel, text, li in self.files:
            for m in _CS_MAP.finditer(text):
                recv, verb, generic = m.group(1), m.group(2), m.group(3)
                spans, close = split_args(text, m.end() - 1)
                if close < 0 or not spans:
                    continue
                a = arg_texts(text, spans)
                path = _cs_str(a[0])
                if path is None or not (path.startswith("/") or path == "" or path.startswith("{")):
                    continue
                if verb == "Methods":
                    meths = [x.upper() for x in all_strings(a[1])] if len(a) > 1 else ["ANY"]
                elif verb == "Hub":
                    meths = ["WS"]
                else:
                    meths = [verb.upper() if verb else "ANY"]
                handler = generic if verb == "Hub" else None
                if not handler and len(a) > 1:
                    hm = re.match(r"^([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)$", a[-1])
                    handler = hm.group(1).split(".")[-1] if hm else None
                var = recv.split(".")[-1]
                for p, ok in self.prefixes(rel, var, m.start()):
                    for meth in meths or ["ANY"]:
                        self.ctx.add_route("aspnetcore", meth, join_path(p, path), rel, li.line(m.start()), handler,
                                           group_from_file(rel), ok)


def run_cs(ctx: _Ctx):
    rels = ctx.files_with(".cs")
    if not rels:
        return
    ns_files: Dict[str, List[str]] = {}
    usings: Dict[str, List[str]] = {}
    minimal = _CsMinimal(ctx)
    for rel in rels:
        if ctx.over_budget():
            ctx.warn("c#: time budget exhausted; remaining files skipped")
            break
        text = ctx.read(rel, "cs")
        if not text:
            continue
        try:
            for m in re.finditer(r"(?m)^[ \t]*namespace\s+([\w.]+)", text):
                ns_files.setdefault(m.group(1), []).append(rel)
            usings[rel] = [m.group(1) for m in re.finditer(
                r"(?m)^[ \t]*(?:global\s+)?using\s+(?:static\s+)?(?:\w+\s*=\s*)?([\w.]+)\s*;", text)]
            if is_test_path(rel):
                continue
            li = LineIndex(text)
            if "[Http" in text or "[Route(" in text or "[AcceptVerbs" in text:
                _cs_controllers(ctx, rel, text, li)
            if re.search(r"\.Map(?:Get|Post|Put|Patch|Delete|Methods|Hub|Group)?\s*(?:<[^>]*>)?\s*\(", text):
                minimal.add(rel, text, li)
        except Exception as exc:
            ctx.warn("c#: failed on %s: %s" % (rel, exc))
    try:
        minimal.resolve()
        minimal.emit()
    except Exception as exc:
        ctx.warn("c#: minimal API resolution failed: %s" % exc)
    for rel, us in usings.items():
        ext, internal = set(), set()
        for u in us:
            if u in ns_files:
                internal.update(ns_files[u][:30])
            else:
                ext.add(".".join(u.split(".")[:2]))
        ctx.add_imports(rel, ext, internal)


# ════════════════════════════════════════════════════════════════════════════
# Entities: Prisma, TypeORM, Mongoose (+ NestJS @Schema), Drizzle, Rails schema.rb, Laravel migrations
# ════════════════════════════════════════════════════════════════════════════

def _col(name, ctype="", pk=False, fk=None, nullable=None) -> dict:
    return {"name": name, "type": ctype or "", "pk": bool(pk), "fk": fk, "nullable": nullable}


def run_prisma(ctx: _Ctx):
    rels = ctx.files_with(".prisma")
    parsed = []
    models: Dict[str, str] = {}
    for rel in rels:
        text = ctx.read(rel, "prisma")
        if not text:
            continue
        try:
            li = LineIndex(text)
            for m in re.finditer(r"(?m)^[ \t]*(model|view|enum|type)\s+(\w+)\s*\{", text):
                _, close = split_args(text, m.end() - 1)
                body = text[m.end(): close if close > 0 else len(text)]
                parsed.append((rel, m.group(1), m.group(2), body, li.line(m.start())))
                if m.group(1) in ("model", "view"):
                    mm = re.search(r"@@map\(\s*(?:name\s*:\s*)?\"([^\"]+)\"", body)
                    models[m.group(2)] = mm.group(1) if mm else m.group(2)
        except Exception as exc:
            ctx.warn("prisma: failed on %s: %s" % (rel, exc))
    for rel, kind, name, body, line in parsed:
        if kind not in ("model", "view"):
            continue
        cols, rels_, fks = [], [], {}
        idm = re.search(r"@@id\(\s*(?:fields\s*:\s*)?\[([^\]]*)\]", body)
        composite = {x.strip() for x in idm.group(1).split(",")} if idm else set()
        for ln in body.split("\n"):
            s = ln.strip()
            if not s or s.startswith("@@"):
                continue
            fm = re.match(r"^(\w+)\s+(\w+(?:\([^)]*\))?)(\[\])?(\?)?\s*(.*)$", s)
            if not fm:
                continue
            fname, ftype, is_list, opt, attrs = fm.groups()
            base_t = ftype.split("(")[0]
            if base_t in models:
                target = models[base_t]
                rm = re.search(r"@relation\(([^)]*)\)", attrs or "")
                fields = re.search(r"fields\s*:\s*\[([^\]]*)\]", rm.group(1)) if rm else None
                if fields:
                    for fcol in [x.strip() for x in fields.group(1).split(",") if x.strip()]:
                        fks[fcol] = target
                        rels_.append({"to": target, "kind": "fk", "column": fcol})
                else:
                    rels_.append({"to": target, "kind": "relationship", "attr": fname})
                continue
            cols.append(_col(fname, ftype + ("[]" if is_list else ""), "@id" in (attrs or "") or fname in composite,
                             None, bool(opt)))
        for c in cols:
            if c["name"] in fks:
                c["fk"] = fks[c["name"]]
        ctx.entities.append({"table": models[name], "label": name, "file": rel, "line": line, "source": "prisma",
                             "columns": cols, "relations": rels_})


_TO_COLS = {"Column", "PrimaryGeneratedColumn", "PrimaryColumn", "CreateDateColumn", "UpdateDateColumn",
            "DeleteDateColumn", "VersionColumn", "ObjectIdColumn", "ViewColumn", "Prop"}
_TS_PROP = re.compile(r"\s*(?:(?:public|private|protected|readonly|declare|static|override|abstract)\s+)*"
                      r"([A-Za-z_$][\w$]*)\s*([!?])?\s*(:)?")


def ts_members(text: str, bs: int, be: int) -> List[tuple]:
    """[(decorators [(name, args)], prop, optional, type, offset)] for a TS class body."""
    out, i = [], bs
    sep, typ, stop = re.compile(r"[\s;,]*"), re.compile(r"[^;=\n]*"), re.compile(r"[{;\n]")
    while i < be:
        i = sep.match(text, i).end()
        if i >= be:
            break
        decs = []
        while True:
            dm = _DECOR_AT.match(text, i)
            if not dm:
                break
            name, j, args = dm.group(0).strip()[1:].split(".")[-1], dm.end(), ""
            pm = _J_PAREN.match(text, j)
            if pm:
                _, close = split_args(text, pm.end() - 1)
                if close < 0:
                    return out
                args, j = text[pm.end():close], close + 1
            decs.append((name, args))
            i = j
        start = i
        pm = _TS_PROP.match(text, i)
        if pm and pm.group(3) and pm.end() <= be:
            tm = typ.match(text, pm.end())
            out.append((decs, pm.group(1), pm.group(2) == "?", tm.group(0).strip(), start))
            k = tm.end()
            if k < be and text[k] == "=":
                nm = re.compile(r"[;\n]").search(text, k, be)
                k = nm.end() if nm else be
            i = max(k + 1, i + 1)
            continue
        nm = stop.search(text, i, be)
        if not nm:
            break
        if nm.group() == "{":
            _, close = split_args(text, nm.start())
            i = close + 1 if close > 0 else be
        else:
            i = nm.end()
    return out


def _opt_str(args: str, key: str) -> Optional[str]:
    m = re.search(r"\b%s\s*:\s*(['\"`])([^'\"`]+)\1" % key, args or "")
    return m.group(2) if m else None


def _typeorm(rel: str, text: str, li: LineIndex, out: list):
    for m in re.finditer(r"@Entity\s*\(", text):
        spans, close = split_args(text, m.end() - 1)
        if close < 0:
            continue
        a = arg_texts(text, spans)
        name = (_opt_str(a[0], "name") if a[0].startswith("{") else first_string(a[0])) if a else None
        cm = _CLASS_KW.search(text, close)
        if not cm or cm.start() - close > 3000:
            continue
        bo = text.find("{", cm.end())
        if bo < 0:
            continue
        _, bc = split_args(text, bo)
        bc = bc if bc > 0 else len(text)
        cols, rels_ = [], []
        for decs, prop, opt, ptype, _off in ts_members(text, bo + 1, bc):
            dn = {d[0]: d[1] for d in decs}
            relkind = next((k for k in ("ManyToOne", "OneToOne", "OneToMany", "ManyToMany") if k in dn), None)
            if relkind:
                tm = re.search(r"=>\s*([A-Za-z_$][\w$]*)", dn[relkind]) or re.match(r"\s*['\"](\w+)['\"]", dn[relkind])
                target = tm.group(1) if tm else re.sub(r"[\[\]<>|].*", "", ptype).strip()
                if relkind == "ManyToOne" or (relkind == "OneToOne" and "JoinColumn" in dn):
                    cname = _opt_str(dn.get("JoinColumn", ""), "name") or prop + "Id"
                    rels_.append({"to": "@class:" + target, "kind": "fk", "column": cname})
                else:
                    rels_.append({"to": "@class:" + target, "kind": "relationship", "attr": prop})
                continue
            colkind = next((k for k in dn if k in _TO_COLS and k != "Prop"), None)
            if not colkind:
                continue
            args = dn[colkind]
            ctype = _opt_str(args, "type") or (first_string(args) if args.strip()[:1] in "'\"`" else None) or ptype
            pk = colkind.startswith("Primary") or colkind == "ObjectIdColumn" or bool(
                re.search(r"\bprimary\s*:\s*true", args))
            nullable = (bool(re.search(r"\bnullable\s*:\s*true", args)) or opt or "| null" in ptype) and not pk
            cols.append(_col(_opt_str(args, "name") or prop, ctype, pk, None, nullable))
        for r in rels_:
            if r["kind"] == "fk":
                hit = next((c for c in cols if c["name"] == r["column"]), None)
                if hit:
                    hit["fk"] = r["to"]
                else:
                    cols.append(_col(r["column"], "", False, r["to"], True))
        out.append({"table": name or snake(cm.group(1)), "label": cm.group(1), "file": rel, "line": li.line(m.start()),
                    "source": "typeorm", "columns": cols, "relations": rels_})


def _mongo_field(key: str, val: str, cols: list, rels_: list):
    v = val.strip()
    arr = v.startswith("[")
    if arr:
        v = v[1:-1].strip() if v.endswith("]") else v[1:]
    ref = _opt_str(v, "ref")
    if v.startswith("{"):
        tm = re.search(r"\btype\s*:\s*([\w.$]+|\[[^\]]*\])", v)
        ctype = tm.group(1).split(".")[-1] if tm else "Mixed"
        required = bool(re.search(r"\brequired\s*:\s*(?:true|\[)", v))
    else:
        ctype = v.split(".")[-1] if re.match(r"^[\w.$]+$", v) else ("Array" if arr else "Mixed")
        required = False
    if arr:
        ctype = "[%s]" % ctype
    if ref:
        rels_.append({"to": "@class:" + ref, "kind": "relationship" if arr else "fk",
                      ("attr" if arr else "column"): key})
        if arr:
            return
    cols.append(_col(key, ctype, False, ("@class:" + ref) if ref else None, not required))


def _mongoose(rel: str, text: str, li: LineIndex, out: list):
    schemas: Dict[str, Tuple[list, list, Optional[str]]] = {}
    for m in re.finditer(r"(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::\s*[^=;\n]+)?=\s*new\s+(?:mongoose\s*\.\s*)?"
                         r"Schema\s*(?:<[^>]*>)?\s*\(", text):
        spans, close = split_args(text, m.end() - 1)
        if not spans:
            continue
        a0s, a0e = spans[0]
        bo = text.find("{", a0s, a0e)
        if bo < 0:
            continue
        ents, _ = split_args(text, bo, limit=200000)
        cols, rels_ = [_col("_id", "ObjectId", True, None, False)], []
        for s, e in ents:
            ent = text[s:e].strip()
            em = re.match(r"""['"]?([\w$]+)['"]?\s*:\s*(.+)$""", ent, re.S)
            if em:
                _mongo_field(em.group(1), em.group(2), cols, rels_)
        coll = _opt_str(text[spans[1][0]:spans[1][1]], "collection") if len(spans) > 1 else None
        schemas[m.group(1)] = (cols, rels_, coll)
    for m in re.finditer(r"(?<![\w$])(?:mongoose\s*\.\s*)?model\s*(?:<[^>]*>)?\s*\(\s*(['\"`])(\w+)\1\s*,\s*"
                         r"([A-Za-z_$][\w$]*)(?:\s*,\s*(['\"`])([\w.-]+)\4)?", text):
        sch = schemas.get(m.group(3))
        if not sch:
            continue
        cols, rels_, coll = sch
        out.append({"table": m.group(5) or coll or plural(m.group(2).lower()), "label": m.group(2), "file": rel,
                    "line": li.line(m.start()), "source": "mongoose", "columns": cols, "relations": rels_})
    for m in re.finditer(r"@Schema\s*\(", text):
        spans, close = split_args(text, m.end() - 1)
        cm = _CLASS_KW.search(text, close if close > 0 else m.end())
        if close < 0 or not cm or cm.start() - close > 500:
            continue
        bo = text.find("{", cm.end())
        _, bc = split_args(text, bo)
        cols, rels_ = [_col("_id", "ObjectId", True, None, False)], []
        for decs, prop, opt, ptype, _off in ts_members(text, bo + 1, bc if bc > 0 else len(text)):
            dn = {d[0]: d[1] for d in decs}
            if "Prop" not in dn:
                continue
            args = dn["Prop"].strip() or "{}"
            if args.startswith("{") and "type" not in args:
                args = args[:-1] + ", type: %s}" % (re.sub(r"\W", "", ptype) or "Mixed")
            _mongo_field(prop, args if args.startswith(("{", "[")) else ptype, cols, rels_)
        coll = _opt_str(" ".join(arg_texts(text, spans)), "collection")
        out.append({"table": coll or plural(cm.group(1).lower()), "label": cm.group(1), "file": rel,
                    "line": li.line(m.start()), "source": "mongoose", "columns": cols, "relations": rels_})


def _drizzle(rel: str, text: str, li: LineIndex, out: list):
    for m in re.finditer(r"(?:export\s+)?const\s+([A-Za-z_$][\w$]*)\s*=\s*(?:pg|mysql|sqlite)Table\s*\(\s*(['\"`])([\w.-]+)"
                         r"\2\s*,\s*\{", text):
        ents, _ = split_args(text, m.end() - 1)
        cols, rels_ = [], []
        for s, e in ents:
            ent = text[s:e].strip()
            em = re.match(r"""['"]?([\w$]+)['"]?\s*:\s*([A-Za-z_$][\w$]*)\s*\(\s*(?:(['"`])([\w.-]+)\3)?(.*)$""", ent, re.S)
            if not em:
                continue
            key, ctype, cname, rest = em.group(1), em.group(2), em.group(4) or em.group(1), em.group(5)
            pk = ".primaryKey(" in rest
            fk = None
            rm = re.search(r"\.references\s*\(\s*\(\s*\)\s*(?::\s*\w+\s*)?=>\s*([A-Za-z_$][\w$]*)\s*\.\s*(\w+)", rest)
            if rm:
                fk = "@class:" + rm.group(1)
                rels_.append({"to": fk, "kind": "fk", "column": cname})
            cols.append(_col(cname, ctype, pk, fk, not pk and ".notNull(" not in rest))
        out.append({"table": m.group(3), "label": m.group(1), "file": rel, "line": li.line(m.start()),
                    "source": "drizzle", "columns": cols, "relations": rels_})


def js_entities(rel: str, text: str, li: LineIndex, out: list):
    if is_test_path(rel):
        return
    if "@Entity" in text:
        _typeorm(rel, text, li, out)
    if "Schema" in text and ("mongoose" in text or "@nestjs/mongoose" in text):
        _mongoose(rel, text, li, out)
    if re.search(r"\b(?:pg|mysql|sqlite)Table\s*\(", text):
        _drizzle(rel, text, li, out)


def rails_schema_entities(ctx: _Ctx, rel: str, text: str):
    li = LineIndex(text)
    ents: Dict[str, dict] = {}
    for m in re.finditer(r"""(?m)^[ \t]*create_table\s+["']([\w.]+)["']([^\n]*?)\bdo\s*\|(\w+)\|""", text):
        table, opts, t = m.group(1), m.group(2), m.group(3)
        em = re.compile(r"(?m)^[ \t]*end\b").search(text, m.end())
        body = text[m.end(): em.start() if em else len(text)]
        cols, rels_ = [], []
        if "id: false" not in opts:
            idt = re.search(r"id:\s*:(\w+)", opts)
            cols.append(_col("id", idt.group(1) if idt else "bigint", True, None, False))
        for cm in re.finditer(r"""(?m)^[ \t]*%s\.(\w+)\s+["':]?(\w+)["']?([^\n]*)""" % re.escape(t), body):
            ctype, cname, rest = cm.groups()
            if ctype == "timestamps":
                cols += [_col("created_at", "datetime", False, None, False), _col("updated_at", "datetime", False,
                                                                                    None, False)]
                continue
            if ctype in ("index", "check_constraint"):
                continue
            if ctype in ("references", "belongs_to"):
                col, target = cname + "_id", plural(cname)
                cols.append(_col(col, "bigint", False, target, "null: false" not in rest))
                rels_.append({"to": target, "kind": "fk", "column": col})
                continue
            cols.append(_col(cname, ctype, False, None, "null: false" not in rest))
        ents[table] = {"table": table, "label": table, "file": rel, "line": li.line(m.start()),
                       "source": "activerecord", "columns": cols, "relations": rels_}
    for fm in re.finditer(r"""add_foreign_key\s+["'](\w+)["']\s*,\s*["'](\w+)["']([^\n]*)""", text):
        src, dst, rest = fm.groups()
        e = ents.get(src)
        if not e:
            continue
        cm = re.search(r"column:\s*[\"':](\w+)", rest)
        col = cm.group(1) if cm else singular(dst) + "_id"
        hit = next((c for c in e["columns"] if c["name"] == col), None)
        if hit:
            hit["fk"] = dst
        if not any(r["kind"] == "fk" and r.get("column") == col for r in e["relations"]):
            e["relations"].append({"to": dst, "kind": "fk", "column": col})
    ctx.entities.extend(ents.values())


def laravel_migration_entities(ctx: _Ctx, rel: str, text: str):
    li = LineIndex(text)
    for m in re.finditer(r"Schema::create\s*\(\s*['\"](\w+)['\"]\s*,\s*(?:static\s+)?function\s*\([^)]*\$(\w+)\s*\)"
                         r"\s*(?::\s*\w+\s*)?\{", text):
        table, var = m.group(1), m.group(2)
        _, bc = split_args(text, m.end() - 1)
        body = text[m.end(): bc if bc > 0 else len(text)]
        cols, rels_ = [], []
        for stmt in body.split(";"):
            sm = re.search(r"\$%s\s*->\s*(\w+)\s*\(\s*(?:['\"](\w+)['\"])?" % re.escape(var), stmt)
            if not sm:
                continue
            method, name = sm.group(1), sm.group(2)
            nullable = "->nullable(" in stmt
            if method in ("id", "bigIncrements", "increments", "uuid", "ulid") and (name is None or method != "uuid"
                                                                                   or "->primary(" in stmt):
                cols.append(_col(name or "id", method, True, None, False))
            elif method in ("timestamps", "timestampsTz", "nullableTimestamps"):
                cols += [_col("created_at", "timestamp", False, None, True), _col("updated_at", "timestamp", False,
                                                                                    None, True)]
            elif method in ("softDeletes", "softDeletesTz"):
                cols.append(_col("deleted_at", "timestamp", False, None, True))
            elif method == "rememberToken":
                cols.append(_col("remember_token", "string", False, None, True))
            elif method in ("foreignId", "foreignUuid", "foreignUlid", "foreignIdFor"):
                if method == "foreignIdFor":
                    cm = re.search(r"foreignIdFor\s*\(\s*\\?([\w\\]+)::class", stmt)
                    if not cm:
                        continue
                    model = cm.group(1).split("\\")[-1]
                    name, target = snake(model) + "_id", plural(snake(model))
                else:
                    if not name:
                        continue
                    target = plural(re.sub(r"_id$", "", name))
                cm = re.search(r"constrained\s*\(\s*['\"](\w+)['\"]", stmt)
                target = cm.group(1) if cm else target
                cols.append(_col(name, method, False, target, nullable))
                rels_.append({"to": target, "kind": "fk", "column": name})
            elif method == "foreign" and name:
                om = re.search(r"->\s*on\s*\(\s*['\"](\w+)['\"]", stmt)
                if om:
                    hit = next((c for c in cols if c["name"] == name), None)
                    if hit:
                        hit["fk"] = om.group(1)
                    rels_.append({"to": om.group(1), "kind": "fk", "column": name})
            elif method in ("index", "unique", "primary", "dropColumn", "engine", "charset", "collation", "comment"):
                if method == "primary":
                    for pk in all_strings(stmt):
                        hit = next((c for c in cols if c["name"] == pk), None)
                        if hit:
                            hit["pk"] = True
            elif name:
                cols.append(_col(name, method, "->primary(" in stmt, None, nullable))
        ctx.entities.append({"table": table, "label": table, "file": rel, "line": li.line(m.start()),
                             "source": "eloquent", "columns": cols, "relations": rels_})


def finalize_entities(ctx: _Ctx):
    by_label: Dict[str, str] = {}
    for e in ctx.entities:
        by_label.setdefault(e["label"], e["table"])
    tables = {e["table"] for e in ctx.entities}

    def fix(to):
        if isinstance(to, str) and to.startswith("@class:"):
            name = to[7:]
            return by_label.get(name) or (name if name in tables else snake(name))
        return to
    for e in ctx.entities:
        for r in e.get("relations") or []:
            r["to"] = fix(r.get("to"))
        for c in e.get("columns") or []:
            if c.get("fk"):
                c["fk"] = fix(c["fk"])
    seen, out = set(), []
    for e in ctx.entities:
        key = (e["table"], e["file"], e["line"])
        if key not in seen:
            seen.add(key)
            out.append(e)
    ctx.entities = out


# ════════════════════════════════════════════════════════════════════════════
# Public entry point
# ════════════════════════════════════════════════════════════════════════════

def extract(repo_root: pathlib.Path, files: List[pathlib.Path]) -> dict:
    """files = every non-ignored file in the repo (absolute paths). Returns
    {"frameworks": [...], "routes": [...], "entities": [...], "imports": {...}, "warnings": [...]}.
    Never raises: failures are reported in "warnings"."""
    try:
        ctx = _Ctx(repo_root, files)
    except Exception as exc:  # pragma: no cover - defensive
        return {"frameworks": [], "routes": [], "entities": [], "imports": {},
                "warnings": ["polyglot: could not initialise: %s" % exc]}
    for name, fn in (("js/ts", run_js), ("java/kotlin", run_java), ("go", run_go), ("ruby", run_ruby),
                     ("php", run_php), ("c#", run_cs), ("prisma", run_prisma)):
        try:
            fn(ctx)
        except Exception as exc:
            ctx.warn("polyglot %s extractor failed: %s: %s" % (name, type(exc).__name__, exc))
    try:
        finalize_entities(ctx)
    except Exception as exc:
        ctx.warn("polyglot entity resolution failed: %s" % exc)
    seen: Set[tuple] = set()
    routes = []
    for r in ctx.routes:
        key = (r["method"], r["path"], r["file"], r["line"])
        if key in seen:
            continue
        seen.add(key)
        routes.append(r)
    routes.sort(key=lambda r: (r["file"], r["line"], r["path"], r["method"]))
    if ctx._warn_overflow:
        ctx.warnings.append("polyglot: %d further warnings suppressed" % ctx._warn_overflow)
    return {"frameworks": sorted(ctx.frameworks), "routes": routes, "entities": ctx.entities,
            "imports": ctx.imports, "warnings": ctx.warnings}


# ════════════════════════════════════════════════════════════════════════════
# CLI + self-test
# ════════════════════════════════════════════════════════════════════════════

def _walk(root: pathlib.Path) -> List[pathlib.Path]:
    out = []
    for dp, dns, fns in os.walk(str(root)):
        dns[:] = sorted(d for d in dns if d not in IGNORED_DIRS and not d.startswith("."))
        out.extend(pathlib.Path(dp) / f for f in sorted(fns))
    return out


_FIXTURES: Dict[str, Dict[str, str]] = {
    "express": {
        "package.json": '{"name": "shop", "dependencies": {"express": "^4.19.0", "axios": "^1.7.0"}}',
        "src/app.js": """
            const express = require('express');
            const apiRouter = require('./routes/api');
            const app = express();
            const API = '/api';
            // app.get('/fake', (req, res) => res.send('no'));
            /* app.post('/commented', handler) */
            app.use(express.json());
            app.use(`${API}/v1`, apiRouter);
            app.get('/health', (req, res) => res.send('see http://example.com // not a comment'));
            module.exports = app;
        """,
        "src/routes/api.js": """
            const { Router } = require('express');
            const users = require('./users');
            const router = Router();
            router.use('/users', users);
            router.get('/status', getStatus);
            module.exports = router;
        """,
        "src/routes/users.js": """
            import express from 'express';
            import * as userController from '../controllers/users';
            import { listUsers, createUser, findByEmail } from '../controllers/users';
            const router = express.Router();
            router.get('/:id', userController.getUser);
            router.route('/')
              .get(listUsers)
              .post(createUser);
            router.get(`/by-email/${email}`, findByEmail);
            export default router;
        """,
        "src/routes/orphan.js": """
            const router = require('express').Router();
            router.delete('/orphan/:id', removeIt);
            module.exports = router;
        """,
        "src/controllers/users.js": "export function getUser(req, res) {}\nexport const listUsers = () => {};\n",
        "client/api.js": """
            import axios from 'axios';
            const api = axios.create({ baseURL: '/api' });
            export const getUsers = () => axios.get('/api/users', { params: {} });
            export const getX = (config) => api.get('/x', config);
        """,
    },
    "nestjs": {
        "package.json": '{"dependencies": {"@nestjs/core": "^10.0.0", "@nestjs/common": "^10.0.0"}}',
        "src/main.ts": """
            import { NestFactory } from '@nestjs/core';
            import { AppModule } from './app.module';
            async function bootstrap() {
              const app = await NestFactory.create(AppModule);
              app.setGlobalPrefix('api');
              await app.listen(3000);
            }
            bootstrap();
        """,
        "src/users/users.controller.ts": """
            import { Controller, Get, Post, Param, Body, UseGuards } from '@nestjs/common';
            @Controller('users')
            export class UsersController {
              constructor(private readonly usersService: UsersService) {}

              @Get()
              findAll() { return this.usersService.findAll(); }

              @Get(':id')
              @UseGuards(AuthGuard('jwt'))
              findOne(@Param('id') id: string) { return this.usersService.findOne(id); }

              @Post()
              async create(@Body() dto: CreateUserDto): Promise<User> { return this.usersService.create(dto); }
            }
        """,
        "src/cats/cats.controller.ts": """
            @Controller({ path: 'cats', version: '1' })
            export class CatsController {
              @Delete(':id')
              remove(@Param('id') id: string) {}
            }
        """,
        "src/events.gateway.ts": "@WebSocketGateway()\nexport class EventsGateway {}\n",
    },
    "nextjs": {
        "package.json": '{"dependencies": {"next": "14.2.0", "react": "18.3.1"}}',
        "pages/api/users/[id].ts": "export default function handler(req, res) { res.status(200).json({}) }\n",
        "pages/api/index.ts": "export default async (req, res) => { res.json({ ok: true }) }\n",
        "pages/api/posts/index.js": "module.exports = (req, res) => { res.end() }\n",
        "app/(admin)/api/items/[itemId]/route.ts": """
            export async function GET(req: Request) { return Response.json({}) }
            export const POST = async (req: Request) => new Response(null, { status: 201 })
        """,
        "src/app/api/hello/route.ts": "const handler = () => new Response('hi');\nexport { handler as GET, handler as HEAD };\n",
        "app/page.tsx": "export default function Page() { return null }\n",
        "app/_lib/route.ts": "export function GET() {}\n",
    },
    "spring": {
        "src/main/java/com/example/web/UserController.java": """
            package com.example.web;

            import com.example.model.User;
            import org.springframework.web.bind.annotation.*;
            import java.util.List;

            @RestController
            @RequestMapping("/api/users")
            public class UserController {
                private static final String SEARCH = "/search";

                @GetMapping("/{id}")
                public ResponseEntity<User> getUser(@PathVariable Long id) { return null; }

                @PostMapping
                public User create(@RequestBody User u) { return u; }

                @RequestMapping(value = SEARCH, method = RequestMethod.GET)
                public List<User> search(@RequestParam String q) { return null; }

                @DeleteMapping(path = "/{id}")
                @PreAuthorize("hasRole('ADMIN')")
                public void delete(@PathVariable Long id) { }
            }
        """,
        "src/main/java/com/example/model/User.java": """
            package com.example.model;

            import jakarta.persistence.*;
            import java.util.List;

            @Entity
            @Table(name = "app_users")
            public class User {
                @Id
                @GeneratedValue(strategy = GenerationType.IDENTITY)
                private Long id;

                @Column(name = "email_address", nullable = false)
                private String email;

                @ManyToOne
                @JoinColumn(name = "org_id")
                private Organization org;

                @OneToMany(mappedBy = "author")
                private List<Post> posts;

                public String getEmail() { return email; }
            }
        """,
        "src/main/java/com/example/model/Organization.java": """
            package com.example.model;
            @Entity
            public class Organization {
                @Id private Long id;
                private String name;
            }
        """,
    },
    "gin": {
        "go.mod": "module example.com/shop\n\ngo 1.22\n",
        "main.go": """
            package main

            import (
            \t"github.com/gin-gonic/gin"
            \t"example.com/shop/handlers"
            )

            func main() {
            \tr := gin.Default()
            \tr.GET("/ping", ping) // r.GET("/commented", x)
            \tv1 := r.Group("/api/v1")
            \t{
            \t\tusers := v1.Group("/users")
            \t\tusers.GET("/:id", handlers.GetUser)
            \t\tusers.POST("", handlers.CreateUser)
            \t}
            \tregisterAdmin(v1)
            \thandlers.RegisterOrders(v1.Group("/orders"))
            \tr.Run()
            }

            func registerAdmin(rg *gin.RouterGroup) {
            \tadmin := rg.Group("/admin")
            \tadmin.DELETE("/cache/*path", clearCache)
            }
        """,
        "handlers/orders.go": """
            package handlers

            import "github.com/gin-gonic/gin"

            func RegisterOrders(g *gin.RouterGroup) {
            \tg.GET("/:orderId", GetOrder)
            }

            func GetUser(c *gin.Context) {}
        """,
        "cmd/api/server.go": """
            package main

            import "net/http"

            func routes() *http.ServeMux {
            \tmux := http.NewServeMux()
            \tmux.HandleFunc("GET /items/{id}", getItem)
            \treturn mux
            }
        """,
    },
    "rails": {
        "config/routes.rb": """
            Rails.application.routes.draw do
              root 'home#index'
              get '/about', to: 'pages#about'
              # get '/commented', to: 'x#y'
              namespace :api do
                scope '/v1' do
                  resources :users, only: [:index, :show] do
                    resources :posts, only: :index
                    member do
                      post :lock
                    end
                  end
                  resource :profile, except: [:destroy]
                  post 'login', to: 'sessions#create'
                end
              end
            end
        """,
    },
    "laravel": {
        "composer.json": '{"autoload": {"psr-4": {"App\\\\": "app/"}}}',
        "routes/api.php": """
            <?php
            use App\\Http\\Controllers\\PhotoController;
            use App\\Http\\Controllers\\UserController;
            use Illuminate\\Support\\Facades\\Route;

            Route::get('/status', function () { return 'ok'; });
            // Route::get('/commented', fn () => 1);
            Route::prefix('v1')->middleware('auth:sanctum')->group(function () {
                Route::get('/users/{id}', [UserController::class, 'show']);
                Route::prefix('admin')->group(function () {
                    Route::post('/reports', 'ReportController@store');
                });
                Route::resource('photos', PhotoController::class)->only(['index', 'show']);
            });
        """,
        "routes/web.php": "<?php\nRoute::resource('posts', PostController::class);\n",
        "app/Http/Controllers/UserController.php": "<?php\nnamespace App\\Http\\Controllers;\nclass UserController {}\n",
    },
    "aspnet": {
        "Controllers/UsersController.cs": """
            using Microsoft.AspNetCore.Mvc;
            namespace Shop.Controllers;

            [ApiController]
            [Route("api/[controller]")]
            public class UsersController : ControllerBase
            {
                [HttpGet("{id:int}")]
                public async Task<ActionResult<User>> GetUser(int id)
                {
                    return Ok();
                }

                [HttpPost]
                public IActionResult Create([FromBody] User u) => Ok();

                [HttpGet("[action]")]
                public IActionResult Search() => Ok();

                [HttpDelete("/absolute/{id}")]
                public IActionResult Remove(int id) => Ok();
            }
        """,
        "Program.cs": """
            var builder = WebApplication.CreateBuilder(args);
            var app = builder.Build();
            app.MapGet("/health", () => "ok");
            var todos = app.MapGroup("/todos");
            todos.MapGet("/{id}", GetTodo);
            todos.MapPost("/", TodoHandlers.Create);
            app.MapGroup("/admin").MapAdmin();
            app.MapHub<ChatHub>("/chat");
            app.Run();
        """,
        "AdminEndpoints.cs": """
            public static class AdminEndpoints
            {
                public static RouteGroupBuilder MapAdmin(this RouteGroupBuilder group)
                {
                    group.MapDelete("/cache", () => Results.Ok());
                    return group;
                }
            }
        """,
    },
    "prisma": {
        "prisma/schema.prisma": """
            datasource db {
              provider = "postgresql"
              url      = env("DATABASE_URL")
            }

            model User {
              id    Int     @id @default(autoincrement())
              email String  @unique
              name  String?
              posts Post[]
              @@map("users")
            }

            model Post {
              id       Int    @id @default(autoincrement())
              title    String // a comment with { braces }
              author   User   @relation(fields: [authorId], references: [id])
              authorId Int
            }

            enum Role {
              USER
              ADMIN
            }
        """,
        "src/entities/order.entity.ts": """
            import { Entity, PrimaryGeneratedColumn, Column, ManyToOne, JoinColumn } from 'typeorm';
            @Entity('orders')
            export class Order {
              @PrimaryGeneratedColumn()
              id: number;

              @Column({ type: 'varchar', nullable: true })
              note?: string;

              @ManyToOne(() => Customer, (c) => c.orders)
              @JoinColumn({ name: 'customer_id' })
              customer: Customer;
            }
        """,
        "src/models/customer.js": """
            const mongoose = require('mongoose');
            const CustomerSchema = new mongoose.Schema({
              name: { type: String, required: true },
              email: String,
              orders: [{ type: mongoose.Schema.Types.ObjectId, ref: 'Order' }],
            });
            module.exports = mongoose.model('Customer', CustomerSchema);
        """,
    },
}


def _fixture_checks() -> Dict[str, Callable[[dict], List[str]]]:
    def has(res, method, path, **kw):
        return any(r["method"] == method and r["path"] == path and all(r.get(k) == v for k, v in kw.items())
                   for r in res["routes"])

    def expect(res, want, absent=()):
        errs = []
        for item in want:
            kw = item[2] if len(item) > 2 else {}
            if not has(res, item[0], item[1], **kw):
                errs.append("missing %s %s %s" % (item[0], item[1], kw or ""))
        for method, path in absent:
            if any(r["path"] == path and (method is None or r["method"] == method) for r in res["routes"]):
                errs.append("unexpected %s %s" % (method or "*", path))
        return errs

    def ent(res, table):
        return next((e for e in res["entities"] if e["table"] == table), None)

    def express(res):
        errs = expect(res, [
            ("GET", "/health", {"prefixResolved": True, "framework": "express"}),
            ("GET", "/api/v1/status", {"handler": "getStatus", "group": "api"}),
            ("GET", "/api/v1/users/{id}", {"handler": "getUser", "group": "users", "prefixResolved": True}),
            ("GET", "/api/v1/users", {"handler": "listUsers"}),
            ("POST", "/api/v1/users", {"handler": "createUser"}),
            ("GET", "/api/v1/users/by-email/{param}", {"handler": "findByEmail"}),
            ("DELETE", "/orphan/{id}", {"prefixResolved": False}),
        ], [(None, "/fake"), (None, "/commented"), (None, "/api/users"), (None, "/x")])
        imp = res["imports"].get("src/app.js") or {}
        if "src/routes/api.js" not in imp.get("internal", []) or "express" not in imp.get("external", []):
            errs.append("imports for src/app.js wrong: %s" % imp)
        if "src/controllers/users.js" not in (res["imports"].get("src/routes/users.js") or {}).get("internal", []):
            errs.append("imports for src/routes/users.js missing controller")
        if "express" not in res["frameworks"]:
            errs.append("express not detected")
        return errs

    def nest(res):
        errs = expect(res, [
            ("GET", "/api/users", {"handler": "findAll", "group": "Users", "framework": "nestjs"}),
            ("GET", "/api/users/{id}", {"handler": "findOne"}),
            ("POST", "/api/users", {"handler": "create"}),
            ("DELETE", "/api/cats/{id}", {"handler": "remove", "group": "Cats"}),
        ])
        if "nestjs-websocket" not in res["frameworks"]:
            errs.append("websocket gateway not noted")
        return errs

    def nextjs(res):
        return expect(res, [
            ("ANY", "/api/users/{id}", {"handler": "handler", "framework": "nextjs"}),
            ("ANY", "/api"), ("ANY", "/api/posts"),
            ("GET", "/api/items/{itemId}", {"handler": "GET"}), ("POST", "/api/items/{itemId}"),
            ("GET", "/api/hello"), ("HEAD", "/api/hello"),
        ], [(None, "/"), (None, "/_lib")])

    def spring(res):
        errs = expect(res, [
            ("GET", "/api/users/{id}", {"handler": "getUser", "group": "User", "framework": "spring"}),
            ("POST", "/api/users", {"handler": "create"}),
            ("GET", "/api/users/search", {"handler": "search"}),
            ("DELETE", "/api/users/{id}", {"handler": "delete"}),
        ])
        e = ent(res, "app_users")
        if not e:
            errs.append("JPA entity app_users missing")
        else:
            cols = {c["name"]: c for c in e["columns"]}
            if not cols.get("id", {}).get("pk"):
                errs.append("app_users.id not pk")
            if cols.get("email_address", {}).get("nullable") is not False:
                errs.append("app_users.email_address nullable wrong")
            if cols.get("org_id", {}).get("fk") != "organization":
                errs.append("app_users.org_id fk wrong: %s" % cols.get("org_id"))
            if not any(r["to"] == "organization" and r["kind"] == "fk" for r in e["relations"]):
                errs.append("app_users relation to organization missing")
        imp = res["imports"].get("src/main/java/com/example/web/UserController.java") or {}
        if "src/main/java/com/example/model/User.java" not in imp.get("internal", []) or \
                "org.springframework" not in imp.get("external", []):
            errs.append("java imports wrong: %s" % imp)
        return errs

    def gin(res):
        errs = expect(res, [
            ("GET", "/ping", {"framework": "gin", "prefixResolved": True}),
            ("GET", "/api/v1/users/{id}", {"handler": "GetUser"}),
            ("POST", "/api/v1/users", {"handler": "CreateUser"}),
            ("DELETE", "/api/v1/admin/cache/{path}", {"handler": "clearCache", "prefixResolved": True}),
            ("GET", "/api/v1/orders/{orderId}", {"handler": "GetOrder", "prefixResolved": True}),
            ("GET", "/items/{id}", {"framework": "net-http"}),
        ], [(None, "/commented")])
        imp = res["imports"].get("main.go") or {}
        if "handlers/orders.go" not in imp.get("internal", []) or "github.com/gin-gonic/gin" not in imp.get(
                "external", []):
            errs.append("go imports wrong: %s" % imp)
        return errs

    def rails(res):
        return expect(res, [
            ("GET", "/", {"handler": "home#index"}),
            ("GET", "/about", {"handler": "pages#about"}),
            ("GET", "/api/v1/users", {"handler": "api/users#index", "group": "users"}),
            ("GET", "/api/v1/users/{id}", {"handler": "api/users#show"}),
            ("GET", "/api/v1/users/{user_id}/posts", {"handler": "api/posts#index"}),
            ("POST", "/api/v1/users/{id}/lock", {"handler": "api/users#lock"}),
            ("GET", "/api/v1/profile/new"), ("POST", "/api/v1/profile"), ("GET", "/api/v1/profile"),
            ("GET", "/api/v1/profile/edit"), ("PATCH", "/api/v1/profile"),
            ("POST", "/api/v1/login", {"handler": "api/sessions#create"}),
        ], [("POST", "/api/v1/users"), ("DELETE", "/api/v1/profile"), (None, "/commented"),
            ("DELETE", "/api/v1/users/{id}")])

    def laravel(res):
        errs = expect(res, [
            ("GET", "/api/status", {"framework": "laravel"}),
            ("GET", "/api/v1/users/{id}", {"handler": "UserController@show", "group": "User"}),
            ("POST", "/api/v1/admin/reports", {"handler": "ReportController@store"}),
            ("GET", "/api/v1/photos", {"handler": "PhotoController@index"}),
            ("GET", "/api/v1/photos/{photo}", {"handler": "PhotoController@show"}),
            ("GET", "/posts"), ("GET", "/posts/create"), ("POST", "/posts"), ("GET", "/posts/{post}"),
            ("GET", "/posts/{post}/edit"), ("PUT", "/posts/{post}"), ("DELETE", "/posts/{post}"),
        ], [("POST", "/api/v1/photos"), (None, "/api/commented")])
        imp = res["imports"].get("routes/api.php") or {}
        if "app/Http/Controllers/UserController.php" not in imp.get("internal", []):
            errs.append("php imports wrong: %s" % imp)
        return errs

    def aspnet(res):
        return expect(res, [
            ("GET", "/api/Users/{id}", {"handler": "GetUser", "group": "Users", "framework": "aspnetcore"}),
            ("POST", "/api/Users", {"handler": "Create"}),
            ("GET", "/api/Users/Search", {"handler": "Search"}),
            ("DELETE", "/absolute/{id}", {"handler": "Remove"}),
            ("GET", "/health"), ("GET", "/todos/{id}", {"handler": "GetTodo"}),
            ("POST", "/todos", {"handler": "Create"}),
            ("DELETE", "/admin/cache", {"prefixResolved": True}),
            ("WS", "/chat", {"handler": "ChatHub"}),
        ])

    def prisma(res):
        errs = []
        u, p = ent(res, "users"), ent(res, "Post")
        if not u or not p:
            return ["prisma entities missing: %s" % [e["table"] for e in res["entities"]]]
        uc = {c["name"]: c for c in u["columns"]}
        if not uc.get("id", {}).get("pk") or not uc.get("name", {}).get("nullable") or "posts" in uc:
            errs.append("users columns wrong: %s" % u["columns"])
        if u["label"] != "User" or u["source"] != "prisma":
            errs.append("users label/source wrong")
        pc = {c["name"]: c for c in p["columns"]}
        if pc.get("authorId", {}).get("fk") != "users":
            errs.append("Post.authorId fk wrong: %s" % pc.get("authorId"))
        if not any(r["to"] == "users" and r["kind"] == "fk" for r in p["relations"]):
            errs.append("Post relation to users missing")
        o = ent(res, "orders")
        if not o or not any(c["name"] == "customer_id" and c["fk"] == "customers" for c in o["columns"]):
            errs.append("typeorm orders entity wrong: %s" % (o and o["columns"]))
        c = ent(res, "customers")
        if not c or not any(r["to"] == "orders" for r in c["relations"]):
            errs.append("mongoose customers entity wrong: %s" % (c and c["relations"]))
        return errs

    return {"express": express, "nestjs": nest, "nextjs": nextjs, "spring": spring, "gin": gin, "rails": rails,
            "laravel": laravel, "aspnet": aspnet, "prisma": prisma}


def _selftest() -> int:
    import tempfile
    import textwrap
    checks = _fixture_checks()
    failed = 0
    for name, files in _FIXTURES.items():
        with tempfile.TemporaryDirectory(prefix="atlas_poly_") as td:
            root = pathlib.Path(td)
            paths = []
            for rel, content in files.items():
                p = root / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(textwrap.dedent(content).lstrip("\n"), encoding="utf-8")
                paths.append(p)
            t0 = time.time()
            try:
                res = extract(root, paths)
                errs = checks[name](res)
            except Exception as exc:  # pragma: no cover
                import traceback
                res, errs = {"routes": [], "entities": [], "warnings": []}, ["crashed: %s" % traceback.format_exc()]
            ms = (time.time() - t0) * 1000
        failed += bool(errs)
        print("%s  %-8s routes=%-3d entities=%-2d %6.1f ms" % ("FAIL" if errs else "PASS", name, len(res["routes"]),
                                                              len(res["entities"]), ms))
        for e in errs:
            print("        - " + e)
        if errs:
            for r in res["routes"]:
                print("          %-6s %-40s %s:%s handler=%s group=%s resolved=%s" % (
                    r["method"], r["path"], r["file"], r["line"], r["handler"], r["group"], r["prefixResolved"]))
            for w in res.get("warnings") or []:
                print("          warning: " + w)
    print("%d/%d fixtures passed" % (len(_FIXTURES) - failed, len(_FIXTURES)))
    return 1 if failed else 0


def main(argv: List[str]) -> int:
    if len(argv) >= 2 and argv[1] in ("--selftest", "--self-test"):
        return _selftest()
    if len(argv) >= 2 and not argv[1].startswith("-"):
        root = pathlib.Path(argv[1])
        if not root.is_dir():
            print("not a directory: %s" % root, file=sys.stderr)
            return 2
        t0 = time.time()
        res = extract(root, _walk(root))
        res["durationMs"] = int((time.time() - t0) * 1000)
        print(json.dumps(res, indent=2))
        return 0
    print("usage: atlas_polyglot.py <repo_path> | --selftest", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
