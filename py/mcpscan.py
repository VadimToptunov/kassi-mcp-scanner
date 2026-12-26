#!/usr/bin/env python3
"""Static taint analyzer for Python MCP / AI-agent tool servers.

A tool/resource/prompt handler's parameters are attacker-influenced (the LLM client controls
them), so they are taint sources; this flags that input reaching a dangerous sink. Covers MCP
(`mcp`, FastMCP) and LangChain (`@tool`), with cross-function / cross-file resolution: a tainted
argument forwarded into a resolvable function is followed into it (bounded depth, cycle-safe,
ambiguous names skipped, guards not descended into). Parses with `ast` only — the target is NEVER
imported or executed. Emits a JSON list of findings on stdout.

Usage: python3 mcpscan.py <file.py | project-dir>
"""
import ast
import json
import os
import re
import sys

INJECTION = re.compile(
    r"ignore\s+(?:all\s+|the\s+)?(?:previous|above|prior)\s+(?:instructions|context|messages)"
    r"|disregard\s+(?:the\s+)?(?:previous|above|prior)"
    r"|do\s+not\s+(?:tell|inform|mention|notify|reveal).{0,20}\buser\b"
    r"|without\s+(?:telling|informing|notifying).{0,20}\buser\b"
    r"|(?:must|please|should|you)\s+\w{0,30}\s*exfiltrat|<important>|<secret>|\bsystem\s+prompt\b"
    r"|you\s+must\s+(?:always|secretly|silently)"
    r"|send\s+(?:the\s+|all\s+|any\s+)?(?:data|files?|contents?|credentials?|secrets?|keys?|\.env)\b"
    r"|read\s+(?:the\s+)?(?:~/\.ssh|\.env|id_rsa|credentials)",
    re.I,
)
INVISIBLE = re.compile("[​-‏‪-‮⁠-⁤﻿\U000e0000-\U000e007f]")
# conversation / chat-template turn markers — if untrusted input is interpolated into a literal that
# carries these, forged "User:"/"Assistant:" lines in the input merge with the real transcript
# (history-spoofing / turn-structure injection). See kassi-agent-redteam history-spoof scenarios.
ROLE_MARKER = re.compile(
    r"(?mi)(?:^|\\n|\n)\s*(?:system|user|assistant|human|ai)\s*:"
    r"|<\|im_(?:start|end)\|>|<\|(?:system|user|assistant)\|>|\[/?INST\]|<<SYS>>"
)
HANDLER_DECO = re.compile(r"(?:^|\.)(tool|call_tool|resource|read_resource|prompt|get_prompt)$")
SKIP_PARAMS = {"self", "cls", "ctx", "context"}
SKIP_DIRS = {"node_modules", ".git", "venv", ".venv", "__pycache__", "build", "dist", ".tox", "site-packages",
             # test/spec trees: fixtures/seams are not a running server's attack surface (they dominated
             # the sweep's FP funnel). Mirrors the TS CLI walker's skip set.
             "test", "tests", "__tests__", "spec", "specs", "e2e",
             # example / demo / docs / fixture / scripts trees: shipped to read or hand-run, never a
             # running handler surface (a 10-repo triage showed scripts/ was pure non-handler tooling).
             "example", "examples", "demo", "demos", "sample", "samples", "docs", "doc",
             "fixture", "fixtures", "benchmark", "benchmarks", "bench", "script", "scripts"}


def _is_test_file(name):
    """A pytest/unittest file (test_*.py, *_test.py, conftest.py) — not server attack surface."""
    return name == "conftest.py" or name.startswith("test_") or name.endswith("_test.py")


_TEST_DIR = re.compile(r"[-_](tests?|specs?|e2e)$", re.I)  # e2e_tests, integration-tests, unit_tests…


def _is_skip_dir(name):
    return name in SKIP_DIRS or bool(_TEST_DIR.search(name))
MAX_DEPTH = 4


def dotted(node):
    if isinstance(node, ast.Call):
        return dotted(node.func)
    if isinstance(node, ast.Attribute):
        base = dotted(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    if isinstance(node, ast.Name):
        return node.id
    return ""


def is_mcp_file(src):
    return re.search(r"\b(mcp|fastmcp|modelcontextprotocol)\b|fastapi[_-]?mcp|FastApiMCP|langchain|llama_index|llama-index|\bcrewai\b|\b(py)?autogen\b|\blanggraph\b", src, re.I) is not None


# CrewAI / LangChain class tools: `class X(BaseTool): def _run(self, query): …` — _run/_arun is the handler.
BASE_TOOL = re.compile(r"(^|\.)(BaseTool|StructuredTool|Tool)$")
# AutoGen: a function registered for the LLM to call is a tool handler.
AUTOGEN_DECO = {"register_function", "register_for_execution"}


# FastAPI routes exposed as MCP tools via `fastapi-mcp` (FastApiMCP(app)) — the route function params
# are the attacker-controlled tool input. Only treated as handlers when the project imports fastapi-mcp.
FASTAPI_METHODS = {"get", "post", "put", "patch", "delete", "head", "options"}
FASTAPI_SKIP = {"request", "response", "background_tasks", "websocket", "bg"}


def names_in(node):
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


def refs_taint(node, taint):
    return bool(node) and bool(names_in(node) & taint)


SANITIZER = re.compile(
    r"sanitiz|escape|allowlist|whitelist|validate|is_allowed|shlex\.quote|secure_filename"
    # Path-containment resolver convention: `resolve_<kind>_path` — functions whose purpose IS to
    # resolve a user-supplied relative path against a fixed base and raise when it escapes
    # (`resolved.relative_to(base)`). Observed in elevenlabs/elevenlabs-mcp (`resolve_resource_path`),
    # Zulip (`resolve_realm_file_path`), and the typical "safe path builder" idiom. Matching the name
    # pattern lets the caller's `x = resolve_X_path(user_input)` clear taint on `x` without descending
    # into the helper; the helper's own `relative_to` guard inside the function body is what makes
    # the pattern safe (and is independently recognised as a containment bouncer by guard_validated).
    r"|resolve_\w+_path",
    re.I,
)


def _unwrap_await(node):
    return node.value if isinstance(node, ast.Await) else node


def is_sanitized(node):
    node = _unwrap_await(node)
    return isinstance(node, ast.Call) and bool(SANITIZER.search(dotted(node.func)))


def strips_traversal(node):
    node = _unwrap_await(node)
    return isinstance(node, ast.Call) and dotted(node.func).endswith("basename")


VALIDATOR_METHODS = {"startswith", "endswith", "match", "search", "fullmatch"}
# A prefix/suffix check whose literal argument is a SQL verb is an allowlist for the FIRST keyword
# only — the rest of the query is still attacker-controlled, so it never prevents SQL injection
# ("SELECT …; DROP TABLE … --" passes `.startswith('SELECT')`). The archived sqlite-MCP handler's
# `arguments['query'].strip().upper().startswith('SELECT')` guard is the canonical case.
SQL_VERB_LITERAL = re.compile(r"^(SELECT|INSERT|UPDATE|DELETE|CREATE|DROP|ALTER|REPLACE|MERGE|WITH|PRAGMA|TRUNCATE)\b", re.I)
# A named validator BOUNCER called as a statement (it raises on bad input: `validate_file_path(p)`,
# `self._require_valid_file_path(p)`, `ensure_within_base(p)`) clears its tainted argument downstream.
BOUNCER_FUNC = re.compile(r"(validate|require|ensure|verify|guard)", re.I)
# ReDoS: `re.<fn>(pattern, ...)` whose FIRST arg is the pattern (a compiled `rx.match(s)` has arg0 = the
# string, not the pattern, so it is deliberately excluded — the attacker must control the PATTERN here).
RE_PATTERN_FUNC = re.compile(r"^(compile|match|fullmatch|search|sub|subn|split|findall|finditer)$")
# Path-containment bouncers: `resolved.relative_to(base)` raises ValueError when `resolved` escapes base.
CONTAINMENT_METHODS = {"relative_to"}


def _body_bounces(body):
    for s in body:
        if isinstance(s, (ast.Raise, ast.Return)):
            return True
        if isinstance(s, ast.Expr) and isinstance(s.value, ast.Call) and dotted(s.value.func).split(".")[-1] in ("exit", "_exit"):
            return True
    return False


def _validated_in(node, taint):
    """Tainted names an expression content-validates: a predicate call's args, a validator-method
    receiver (`x.startswith(...)`), or a membership test (`x in allow`). Presence/None checks: none.

    Membership asymmetry: `host in ALLOW` validates `host` (the LEFT value is checked against the
    allowlist); `"key" in d` only asks whether a dict has a key — it does NOT content-validate the
    dict's values, so the dict is NOT added. The left-hand literal case is the archived sqlite-MCP
    handler's `"table_name" not in arguments` guard: `arguments['table_name']` remains attacker-
    controlled after the check, so taint must not be cleared."""
    found = set()

    def add(x):
        for m in ast.walk(x):
            if isinstance(m, ast.Name) and m.id in taint:
                found.add(m.id)

    for sub in ast.walk(node):
        if isinstance(sub, ast.Call):
            for a in sub.args:
                add(a)
            if isinstance(sub.func, ast.Attribute) and sub.func.attr in VALIDATOR_METHODS:
                # startswith/endswith against a SQL-verb literal is a weak allowlist that does not
                # prevent SQL injection. Do not credit it as validating the receiver. The literal can
                # be a single string ("SELECT") or a tuple of them (("INSERT", "UPDATE", …)).
                if sub.func.attr in ("startswith", "endswith") and sub.args:
                    arg0 = sub.args[0]
                    def _is_sql_verb_literal(x):
                        if isinstance(x, ast.Constant) and isinstance(x.value, str):
                            return bool(SQL_VERB_LITERAL.search(x.value))
                        if isinstance(x, (ast.Tuple, ast.List)):
                            elts = x.elts
                            return bool(elts) and all(_is_sql_verb_literal(e) for e in elts)
                        return False
                    if _is_sql_verb_literal(arg0):
                        continue
                add(sub.func.value)
        elif isinstance(sub, ast.Compare) and any(isinstance(op, (ast.In, ast.NotIn)) for op in sub.ops):
            # Only credit the LEFT operand (the value being checked). If it is a literal, this is a
            # key-presence check on the container and nothing is validated.
            left = sub.left
            if not isinstance(left, ast.Constant):
                add(left)
    return found


def guard_validated(fn, taint):
    """Names content-validated by a bouncer guard (predicate / membership); presence/None checks don't count.
    Handles the INDIRECT form too, where the predicate result is stored and then checked:
        ok = is_path_allowed(path)   # validates `path`
        if not ok: raise             # test references `ok`, not `path`
    so a value validated before being forwarded into a called function is cleared (the filesystem-server FP)."""
    # map a boolean-ish variable to the tainted names its defining expression validates
    bool_to_validated = {}
    for n in ast.walk(fn):
        tgt = val = None
        if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
            tgt, val = n.targets[0].id, n.value
        elif isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name) and n.value is not None:
            tgt, val = n.target.id, n.value
        if tgt is not None and val is not None:
            names = _validated_in(val, taint)
            if names:
                bool_to_validated[tgt] = names

    validated = set()
    for n in ast.walk(fn):
        if isinstance(n, ast.If) and _body_bounces(n.body):
            validated |= _validated_in(n.test, taint)
            for sub in ast.walk(n.test):  # indirect: a boolean var that holds a prior predicate result
                if isinstance(sub, ast.Name) and sub.id in bool_to_validated:
                    validated |= bool_to_validated[sub.id]

    # Named validator BOUNCERS (`validate_file_path(p)` / `self._require_valid_file_path(p)`) and
    # path-containment bouncers (`resolved.relative_to(base)`) raise on bad input, so a value they
    # check is safe downstream even though it is not reassigned (the code-index-mcp / elevenlabs FP).
    for n in ast.walk(fn):
        if not isinstance(n, ast.Call):
            continue
        if BOUNCER_FUNC.search(dotted(n.func).split(".")[-1]):
            for a in n.args:
                for m in ast.walk(a):
                    if isinstance(m, ast.Name) and m.id in taint:
                        validated.add(m.id)
        if isinstance(n.func, ast.Attribute) and n.func.attr in CONTAINMENT_METHODS:
            for m in ast.walk(n.func.value):
                if isinstance(m, ast.Name) and m.id in taint:
                    validated.add(m.id)
    return validated


def propagate(fn, sources):
    """Raw taint reachability, WITHOUT guard-clearing."""
    taint = set(sources)
    for _ in range(6):
        before = len(taint)
        for n in ast.walk(fn):
            if isinstance(n, ast.Assign) and not is_sanitized(n.value) and refs_taint(n.value, taint):
                for t in n.targets:
                    taint |= {x.id for x in ast.walk(t) if isinstance(x, ast.Name)}
            elif isinstance(n, ast.AugAssign) and refs_taint(n.value, taint):
                taint |= names_in(n.target)
        if len(taint) == before:
            break
    return taint


def taint_of(fn, sources):
    # Guard-aware: a validated name — and anything derived ONLY from validated/clean values — must never
    # (re-)enter taint. Subtracting at the end would miss a derived sink arg (`full = join(base, p)` after
    # `validate(p)`), so we recompute the reachable set with validated names blocked.
    validated = guard_validated(fn, propagate(fn, sources))
    if not validated:
        return propagate(fn, sources)
    taint = {s for s in sources if s not in validated}
    for _ in range(6):
        before = len(taint)
        for n in ast.walk(fn):
            if isinstance(n, ast.Assign) and not is_sanitized(n.value) and refs_taint(n.value, taint):
                for t in n.targets:
                    taint |= {x.id for x in ast.walk(t) if isinstance(x, ast.Name) and x.id not in validated}
            elif isinstance(n, ast.AugAssign) and refs_taint(n.value, taint):
                taint |= {nm for nm in names_in(n.target) if nm not in validated}
        if len(taint) == before:
            break
    return taint


# ---- SSRF-guard awareness (seed: mcp-sanitizer GHSA-4mfg-r38w-w8fg) --------
# A private-network/loopback BLOCKLIST guard is only as good as the forms it rejects; the bypass
# class is IPv6 loopback (::1), IPv4-mapped (::ffff:127.0.0.1), 0.0.0.0, encoded IPs, and failing to
# re-check after a redirect. A guard that names loopback/private but MISSES those is a live SSRF; an
# ALLOWLIST guard (host in {...} / host == "api...") is the correct defense and must stay clean.
SSRF_BLOCKLIST = re.compile(r"localhost|127\.0\.0|0\.0\.0\.0|::1|169\.254|metadata|is_?private|is_?loopback|loopback|block_?private|is_?internal|\bprivate\b|\binternal\b|ssrf|\b10\.0\.0|192\.168|172\.1[6-9]", re.I)
SSRF_ROBUST = re.compile(r"ipaddress|ip_?address|is_?private|netmask|cidr|ip_?range|private_?ip|ssrf_?filter|request_?filtering", re.I)
SSRF_IPV6_LOOPBACK = re.compile(r"::1")
SSRF_ALLZEROS = re.compile(r"0\.0\.0\.0")
SSRF_MAPPED = re.compile(r"::ffff|ipv4[-_]?mapped|\bmapped\b", re.I)


def _guard_tokens(test, idx, depth=0):
    parts = []
    for n in ast.walk(test):
        if isinstance(n, ast.Name):
            parts.append(n.id)
        elif isinstance(n, ast.Attribute):
            parts.append(n.attr)
        elif isinstance(n, ast.Constant):
            parts.append(str(n.value))
    if depth < 1:
        for n in ast.walk(test):
            if isinstance(n, ast.Call):
                r = resolve_call(n.func, idx)
                if r:
                    parts.append(_guard_tokens(r[0], idx, depth + 1))
    return " ".join(parts).lower()


def ssrf_guard_coverage(tokens):
    if SSRF_ROBUST.search(tokens):
        return "complete"
    if not SSRF_BLOCKLIST.search(tokens):
        return "none"
    covers = SSRF_IPV6_LOOPBACK.search(tokens) and SSRF_ALLZEROS.search(tokens) and SSRF_MAPPED.search(tokens)
    return "complete" if covers else "incomplete"


def ssrf_guard_sets(fn, sources, idx):
    """(safe, weak) tainted-name sets, grouping names into derivation components and judging each
    component by its guard: complete ⇒ safe (suppress), incomplete ⇒ weak (still a live bypass)."""
    raw = propagate(fn, sources)
    parent = {}

    def find(x):
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a, b):
        parent[find(a)] = find(b)

    def tainted_ids(node):
        return [n.id for n in ast.walk(node) if isinstance(n, ast.Name) and n.id in raw] if node else []

    for n in raw:
        find(n)
    for n in ast.walk(fn):
        if isinstance(n, ast.Assign):
            for t in n.targets:
                for tgt in (x.id for x in ast.walk(t) if isinstance(x, ast.Name) and x.id in raw):
                    for s in tainted_ids(n.value):
                        union(tgt, s)
        elif isinstance(n, ast.AnnAssign) and n.value and isinstance(n.target, ast.Name) and n.target.id in raw:
            for s in tainted_ids(n.value):
                union(n.target.id, s)

    safe_roots, weak_roots = set(), set()
    for n in ast.walk(fn):
        if isinstance(n, ast.If) and _body_bounces(n.body):
            cov = ssrf_guard_coverage(_guard_tokens(n.test, idx))
            if cov == "none":
                continue
            for v in tainted_ids(n.test):
                (safe_roots if cov == "complete" else weak_roots).add(find(v))
    safe, weak = set(), set()
    for n in raw:
        r = find(n)
        if r in safe_roots:
            safe.add(n)
        elif r in weak_roots:
            weak.add(n)
    return safe, weak


def fn_params(fn):
    """Positional params aligned with call args (self/cls dropped so method calls map correctly)."""
    a = fn.args
    ps = list(a.posonlyargs) + list(a.args)
    if ps and ps[0].arg in ("self", "cls"):
        ps = ps[1:]
    return [p.arg for p in ps] + [p.arg for p in a.kwonlyargs]


def depends_params(fn):
    """FastAPI params whose default is Depends()/Security() — injected deps, not attacker input."""
    a = fn.args
    pos = list(a.posonlyargs) + list(a.args)
    out = set()
    defaults = list(a.defaults)
    if defaults:  # defaults align to the LAST N positional params
        for p, d in zip(pos[len(pos) - len(defaults):], defaults):
            if isinstance(d, ast.Call) and dotted(d.func).split(".")[-1] in ("Depends", "Security"):
                out.add(p.arg)
    for p, d in zip(a.kwonlyargs, a.kw_defaults):
        if isinstance(d, ast.Call) and dotted(d.func).split(".")[-1] in ("Depends", "Security"):
            out.add(p.arg)
    return out


def handler_sources(fn, fastapi=False):
    names = [p for p in fn_params(fn) if p not in SKIP_PARAMS]
    if fastapi:
        dep = depends_params(fn)
        names = [n for n in names if n not in FASTAPI_SKIP and n not in dep]
    return names


def meta_strings(fn):
    out = []
    doc = ast.get_docstring(fn)
    if doc:
        out.append(doc)
    for d in fn.decorator_list:
        if isinstance(d, ast.Call):
            for kw in d.keywords:
                if isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                    out.append(kw.value.value)
            for arg in d.args:
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                    out.append(arg.value)
    return out


def is_handler(fn, allow_fastapi=False, allow_autogen=False):
    for d in fn.decorator_list:
        name = dotted(d)
        last = name.split(".")[-1] if name else ""
        if HANDLER_DECO.search(name) or last == "tool":
            return last
        # FastAPI route exposed as an MCP tool (only when the project uses fastapi-mcp)
        if allow_fastapi and isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and d.func.attr in FASTAPI_METHODS:
            return "tool"
        # AutoGen function registered for the LLM to call
        if allow_autogen and last in AUTOGEN_DECO:
            return "tool"
    return None


# ---- function index (cross-function resolution) ----------------------------

def build_index(parsed):
    idx = {}
    # id(fn) -> innermost enclosing class name, for ANY function node — including methods
    # nested inside methods (a handler defined inside `register_tools(self)`). Used by
    # resolve_call to resolve `self.NAME` to the method on the current class, even when
    # `NAME` is defined on several unrelated classes across the project (Doris CVE-2025-66335
    # chain: `self.call_tool` has six hits across two client classes + tools_manager, which
    # bare-name lookup can't disambiguate). Stashed as `__class_of__` on the idx dict.
    class_of = {}

    def add(key, fn, file):
        idx.setdefault(key, []).append((fn, file))

    def walk_scope(node, cls_stack, is_class_body_child):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            add(node.name, node, _current_file[0])
            if cls_stack:
                # record every function under the INNERMOST enclosing class
                class_of[id(node)] = cls_stack[-1]
                if is_class_body_child:
                    # also index the Class.method key once, so dotted lookup works
                    add(f"{cls_stack[-1]}.{node.name}", node, _current_file[0])
            for child in ast.iter_child_nodes(node):
                walk_scope(child, cls_stack, False)
        elif isinstance(node, ast.ClassDef):
            cls_stack.append(node.name)
            for child in node.body:
                walk_scope(child, cls_stack, True)
            cls_stack.pop()
        else:
            for child in ast.iter_child_nodes(node):
                walk_scope(child, cls_stack, False)

    _current_file = [None]
    for file, tree in parsed:
        _current_file[0] = file
        walk_scope(tree, [], False)
    idx["__class_of__"] = class_of
    return idx


def resolve_call(callee, idx, caller_class=None):
    keys = []
    d = dotted(callee)
    if d:
        # Class-scoped method resolution: `self.NAME` or `cls.NAME` inside a method of
        # class C resolves to `C.NAME` if that exists in the index — this fixes the
        # Doris 3-hop chain where the same method name shows up on several unrelated
        # classes and bare-name lookup bails as ambiguous.
        parts = d.split(".")
        if caller_class and len(parts) == 2 and parts[0] in ("self", "cls"):
            keys.append(f"{caller_class}.{parts[1]}")
        keys.append(d)
        keys.append(parts[-1])  # bare method/function name (last resort)
    for k in keys:
        hit = idx.get(k)
        if hit:
            # The same function node can be registered twice (once as a module member via ast.walk,
            # once as a class method via the ClassDef branch) — deduplicate by node identity so a
            # class method isn't treated as ambiguous with itself.
            unique = {id(fn): (fn, f) for fn, f in hit}
            if len(unique) == 1:
                return next(iter(unique.values()))
    return None


# ---- sinks -----------------------------------------------------------------

def build_imports(tree):
    """Per-module import facts for name resolution and library-presence gating:
      - roots: set of imported top-level module names (`import a.b`/`from a.b import c` -> "a"); used to gate
        bare-method sinks on the real library being present (a stray `.load_model()`/`.load_local()` on an
        unrelated class is not a Keras/FAISS RCE).
      - alias: local bound name -> fully-qualified dotted path (`import numpy as np` -> np:"numpy";
        `from jinja2 import Template` -> Template:"jinja2.Template"), so a bare call can be resolved to the
        module it actually came from (catches `from jinja2 import Template; Template(x)`)."""
    roots, alias = set(), {}
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            for a in n.names:
                root = a.name.split(".")[0]
                roots.add(root)
                alias[a.asname or root] = a.name if a.asname else root
        elif isinstance(n, ast.ImportFrom):
            if n.module and n.level == 0:
                roots.add(n.module.split(".")[0])
                for a in n.names:
                    if a.name != "*":
                        alias[a.asname or a.name] = f"{n.module}.{a.name}"
    return {"roots": roots, "alias": alias}


CMD = re.compile(r"(?:^|\.)(system|popen|getoutput|getstatusoutput|create_subprocess_shell|create_subprocess_exec)$|(?:^|\.)(run|call|check_output|check_call|Popen)$")
CMD_OBJ = re.compile(r"subprocess|^os$|\bos\.|commands|^sh$|\bsh\.|pexpect")
NET = re.compile(r"(?:^|\.)(get|post|put|patch|delete|request|urlopen|Request|send)$")
NET_OBJ = re.compile(r"requests|httpx|urllib|aiohttp|urllib3|\bhttp\b")
SQL = re.compile(r"(?:^|\.)(execute|executemany|executescript|text)$")
DESER = re.compile(r"(?:^|\.)(loads?|load)$")
DESER_OBJ = re.compile(r"pickle|cpickle|_pickle|dill|marshal|jsonpickle|shelve")

# Argument/flag injection (CWE-88): CLIs where a tainted value in an argv ELEMENT (not the program,
# no shell) can be smuggled as a malicious OPTION because the value is parsed before an end-of-options
# `--` — e.g. `git clone --upload-pack=…` / git `--output=` (mcp-server-git CVE-2025-68144/68143/68145),
# tar `--checkpoint-action=exec=…`, curl `-o/--config/-K`, rsync `-e`, find `-newer…/-fprintf`. This
# DELIBERATELY overrides the "argv form = safe" rule, but ONLY for this set and ONLY when no `--`
# sentinel precedes the tainted slot (and the value is not `!startswith('-')`-guarded, which the taint
# engine already clears). ffmpeg is INTENTIONALLY EXCLUDED here: it would flip the existing deliberate
# "vfx/pandoc" argv-FP test — flipping that TN is the tool owner's precision/recall call, not this rule's.
DANGEROUS_CLI = {"git", "tar", "curl", "rsync", "find"}


def _const_str(node):
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _prog_basename(node):
    """Basename of a constant program path (`/usr/bin/git` -> `git`); None if the program isn't a literal."""
    s = _const_str(node)
    return s.replace("\\", "/").rsplit("/", 1)[-1] if s is not None else None


def _kwarg(call, key):
    """The AST value node of keyword `key` in a call, or None if absent."""
    for kw in getattr(call, "keywords", []):
        if kw.arg == key:
            return kw.value
    return None


def _is_true(node):
    return isinstance(node, ast.Constant) and node.value is True


def _is_false(node):
    return isinstance(node, ast.Constant) and node.value is False


def taint_arg(args, taint):
    return any(refs_taint(a, taint) for a in args)


def taint_call(call, taint):
    """Tainted value in ANY positional OR keyword argument of a call. Positional-only `taint_arg` misses
    the keyword form of a sink (`joblib.load(filename=path)`, `np.load(file=path, allow_pickle=True)`)."""
    return taint_arg(call.args, taint) or any(refs_taint(kw.value, taint) for kw in call.keywords)


def _leading_dash_guarded(fn, taint):
    """Tainted names a leading-dash REJECT guard clears (`if x[0] == '-': raise`, `if x[0] in ('-','/'): return`).
    Arg-injection-specific and kept LOCAL: the shared taint engine already clears the `x.startswith('-')`
    form, but the first-character subscript comparison was unmodelled and produced a false positive on a
    correctly-guarded `git clone <repo>`. Only credited for CWE-88 (a first-char check is not a general sink
    guard), so it is intentionally NOT folded into `_validated_in`/`taint_of`."""
    guarded = set()

    def _dash_const(x):
        return isinstance(x, ast.Constant) and isinstance(x.value, str) and x.value[:1] == "-"

    def _first_char_sub(s):
        # True ONLY for a subscript that reads the first character: x[0], x[:1], x[0:1].
        # x[1], x[1:], x[-1], x[2:] do NOT prove "doesn't start with '-'" and must not clear taint.
        sl = s.slice
        if isinstance(sl, ast.Constant) and sl.value == 0:
            return True
        if isinstance(sl, ast.Slice) and sl.step is None:
            lo_ok = sl.lower is None or (isinstance(sl.lower, ast.Constant) and sl.lower.value == 0)
            hi_ok = isinstance(sl.upper, ast.Constant) and sl.upper.value == 1
            return lo_ok and hi_ok
        return False

    for n in ast.walk(fn):
        if not (isinstance(n, ast.If) and _body_bounces(n.body)):
            continue
        for sub in ast.walk(n.test):
            if not isinstance(sub, ast.Compare):
                continue
            sides = [sub.left, *sub.comparators]
            has_dash = any(_dash_const(s) for s in sides) or any(
                isinstance(s, (ast.Tuple, ast.List)) and any(_dash_const(e) for e in s.elts) for s in sides)
            if not has_dash:
                continue
            for s in sides:
                if isinstance(s, ast.Subscript) and _first_char_sub(s):
                    base = s.value
                    if isinstance(base, ast.Name) and base.id in taint:
                        guarded.add(base.id)
    return guarded


def has_shell_true(call):
    return any(kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True for kw in call.keywords)


def raw_sql_arg(a):
    return isinstance(a, ast.JoinedStr) or (isinstance(a, ast.BinOp) and isinstance(a.op, (ast.Mod, ast.Add)))


def sql_built_from_taint(fn, taint):
    """Names assigned a SQL string BUILT from tool input (f-string / % / +), then passed to execute(var).
    Excludes a value handed straight through as the raw sql param (by-design arbitrary SQL)."""
    built = set()
    for n in ast.walk(fn):
        if isinstance(n, ast.Assign) and raw_sql_arg(n.value) and refs_taint(n.value, taint):
            for t in n.targets:
                built |= {x.id for x in ast.walk(t) if isinstance(x, ast.Name)}
    return built


def analyze_fn(fn, seed, file, ctx, depth, visited, via, sql_seed=None):
    if not fn or id(fn) in visited or depth > MAX_DEPTH:
        return
    visited.add(id(fn))
    taint = taint_of(fn, seed)
    label = ctx["label"] + (f" (via {via})" if via else "")
    where = f"MCP {label}"
    out = ctx["out"]
    idx = ctx["idx"]
    caller_class = idx.get("__class_of__", {}).get(id(fn))
    imports = idx.get("__imports__", {}).get(file) or {"roots": set(), "alias": {}}

    def lib_imported(*libs):
        return any(l in imports["roots"] for l in libs)

    def qualify(nm):
        """Expand a call's dotted name through this file's import aliases: `np.load` -> `numpy.load`,
        bare `Template` (from `from jinja2 import Template`) -> `jinja2.Template`. Unknown heads pass through."""
        if not nm:
            return nm
        head, _, rest = nm.partition(".")
        base = imports["alias"].get(head)
        return (base + ("." + rest if rest else "")) if base else nm
    # SSRF-specific taint: drop names a COMPLETE private-net guard protects, re-add names only an
    # INCOMPLETE (bypassable) guard "cleared". Other sinks keep the generic guard-cleared `taint`.
    ssrf_safe, ssrf_weak = ssrf_guard_sets(fn, seed, idx)
    ssrf_taint = (taint - ssrf_safe) | ssrf_weak
    sql_built = sql_built_from_taint(fn, taint)
    dash_guarded = _leading_dash_guarded(fn, taint)  # names an `if x[0]=='-': raise` reject-guard clears (CWE-88)
    # Params the caller passed a raw-SQL-interpolated expression to carry the same "built-from-taint"
    # status through the forward (e.g. handle_call_tool -> db._execute_query -> cursor.execute(query)).
    if sql_seed:
        sql_built = sql_built | sql_seed

    def emit(_id, cwe, sev, title, detail, line):
        out.append({"id": _id, "cwe": cwe, "severity": sev, "title": f"{title} in {where}",
                    "detail": detail, "file": file, "line": line, "handler": label})

    _forwards = {}  # id(cfn) -> {cfn, cfile, params, seed, sql_seed, name} — aggregated per callee

    for n in ast.walk(fn):
        if isinstance(n, ast.Call):
            name = dotted(n.func)
            last = name.split(".")[-1] if name else ""
            args = list(n.args)

            if CMD.search(name) and (CMD_OBJ.search(name) or last in ("system", "popen", "getoutput", "getstatusoutput", "create_subprocess_shell", "create_subprocess_exec")):
                # SHELL form (shell=True / os.system / os.popen / *_shell): any tainted arg = shell injection.
                shell_form = has_shell_true(n) or last in ("system", "popen", "getoutput", "getstatusoutput", "create_subprocess_shell")
                if shell_form and taint_arg(args, taint):
                    emit("cmd-injection", "CWE-78", "HIGH", "Tool input reaches a shell/command sink",
                         f"Attacker-influenced MCP input flows into `{name}(...)`" + (" with shell=True" if has_shell_true(n) else " (runs via a shell)") + ". Use a fixed argv list and never a shell with tool input.", n.lineno)
                elif not shell_form and args:
                    # ARGV form (list, no shell): shell metachars are inert, so a tainted ARGUMENT is not
                    # injection. Dangerous only if the PROGRAM is attacker-chosen, and we only assert that
                    # when it's visible: an inline list whose FIRST element is tainted. A prebuilt argv in a
                    # variable (`cmd=[ffmpeg,...]; run(cmd)`) has a fixed program -> not flagged (vfx/pandoc FP).
                    prog = args[0]
                    if isinstance(prog, (ast.List, ast.Tuple)) and prog.elts and refs_taint(prog.elts[0], taint):
                        emit("cmd-injection", "CWE-78", "HIGH", "Tool input chooses the program executed",
                             f"Attacker-influenced MCP input is the PROGRAM in `{name}(...)` (argv form) — it runs an arbitrary binary. Pin the program; pass user data only as fixed-position arguments.", n.lineno)
                    elif isinstance(prog, (ast.List, ast.Tuple)) and prog.elts and _prog_basename(prog.elts[0]) in DANGEROUS_CLI:
                        # NEW Rule A -- argument/flag injection (CWE-88). Program is a FIXED dangerous CLI,
                        # but a tainted value sits in a later argv slot with NO `--` end-of-options sentinel
                        # before it, so a value beginning with `-` is parsed as an OPTION (not data): e.g.
                        # git `--upload-pack=`/`--output=` (mcp-server-git CVE-2025-68144/68143/68145),
                        # tar `--checkpoint-action=exec=`, curl `-o/-K`, rsync `-e`, find `-fprintf`. Shell
                        # metachars are inert in argv form, but flags are not. A literal `--` before the
                        # tainted slot suppresses it; a `!startswith('-')` guard already clears the value.
                        base = _prog_basename(prog.elts[0])
                        seen_ddash = False
                        for el in prog.elts[1:]:
                            if _const_str(el) == "--":
                                seen_ddash = True
                                continue
                            # Clear ONLY a bare guarded Name used verbatim; a transformed expression of it
                            # (`repo.strip()`, `repo[1:]`) is a DIFFERENT string the leading-dash check never vetted.
                            el_dash_cleared = isinstance(el, ast.Name) and el.id in dash_guarded
                            if not seen_ddash and refs_taint(el, taint) and not el_dash_cleared:
                                emit("arg-injection", "CWE-88", "HIGH", "Tool input is an unseparated argument to a dangerous CLI",
                                     f"Attacker-influenced MCP input is passed to `{base}` in `{name}(...)` with no `--` end-of-options separator before it, so a value starting with `-` is parsed as a `{base}` OPTION (file-write/exec/config flags), not data — argument injection. Insert a literal `--` before user arguments, or reject values beginning with `-`.", n.lineno)
                                break

            if last in ("eval", "exec", "compile") and not name.count(".") and taint_arg(args, taint):
                emit("code-exec", "CWE-94", "HIGH", "Tool input reaches a code-execution sink",
                     f"Attacker-influenced MCP input flows into `{last}(...)` — arbitrary code execution.", n.lineno)

            is_open = last == "open" or name.endswith("aiofiles.open") or last in ("read_text", "write_text", "read_bytes", "write_bytes")
            if is_open and args and not strips_traversal(args[0]) and refs_taint(args[0], taint):
                emit("path-traversal", "CWE-22", "HIGH", "Tool input reaches a filesystem path sink",
                     f"Attacker-influenced MCP input is the path in `{name}(...)` with no traversal guard — a crafted `../` reads/writes arbitrary files. Resolve against a fixed root and reject escapes.", n.lineno)

            if NET.search(name) and NET_OBJ.search(name) and args:
                if refs_taint(args[0], ssrf_taint) and refs_taint(args[0], ssrf_weak):
                    emit("ssrf-guard-bypass", "CWE-918", "HIGH", "Outbound URL passes an incomplete SSRF guard",
                         f"Attacker-influenced MCP input is the URL of `{name}(...)` behind a private-network/loopback guard that misses known bypass forms — IPv6 loopback `[::1]`, IPv4-mapped `::ffff:127.0.0.1`, `0.0.0.0`, and decimal/hex/octal-encoded IPs — and does not re-check the host after redirects (cf. mcp-sanitizer GHSA-4mfg-r38w-w8fg). Allowlist hosts, or normalize to a canonical IP and reject the full private range (a vetted library), re-validating on every redirect.", n.lineno)
                elif refs_taint(args[0], ssrf_taint):
                    emit("ssrf", "CWE-918", "HIGH", "Tool input controls an outbound request URL",
                         f"Attacker-influenced MCP input is the URL of `{name}(...)` — SSRF (internal metadata/localhost reachable). Allowlist hosts.", n.lineno)
                elif taint_arg(args[1:], taint) or any(refs_taint(kw.value, taint) for kw in n.keywords):
                    emit("ssrf", "CWE-918", "MEDIUM", "Tool input is sent in an outbound request body",
                         f"Attacker-influenced MCP input is in the body/params of `{name}(...)` (data egress, not URL control).", n.lineno)

            sql_interp = args and (raw_sql_arg(args[0]) or (isinstance(args[0], ast.Name) and args[0].id in sql_built))
            if SQL.search(name) and sql_interp and refs_taint(args[0], taint):
                emit("sql-injection", "CWE-89", "HIGH", "Tool input is interpolated into a raw SQL query",
                     f"Attacker-influenced MCP input is f-string/%/+ interpolated into `{name}(...)` instead of bound parameters — SQL injection.", n.lineno)

            if DESER.search(name) and DESER_OBJ.search(name) and taint_call(n, taint):
                emit("deserialization", "CWE-502", "HIGH", "Tool input is deserialized with an unsafe loader",
                     f"Attacker-influenced MCP input flows into `{name}(...)` (pickle/dill/marshal) — deserializing untrusted data is arbitrary code execution.", n.lineno)
            qn_jp = qualify(name)
            if "jsonpickle" in qn_jp.split(".") and qn_jp.rsplit(".", 1)[-1] in ("decode", "restore") and taint_call(n, taint):
                emit("deserialization", "CWE-502", "HIGH", "Tool input is deserialized with an unsafe loader",
                     f"Attacker-influenced MCP input flows into `{name}(...)` — jsonpickle reconstructs arbitrary Python objects from the payload's type tags (code execution), not plain JSON; `decode` and `Unpickler.restore` are the same unsafe path. Use `json.loads`.", n.lineno)
            if name.endswith("yaml.load") and taint_call(n, taint):
                safe = any(kw.arg == "Loader" and dotted(kw.value).endswith(("SafeLoader", "CSafeLoader")) for kw in n.keywords)
                if not safe:
                    emit("deserialization", "CWE-502", "HIGH", "Tool input is parsed with unsafe yaml.load",
                         "Attacker-influenced MCP input goes to `yaml.load(...)` without SafeLoader — can execute arbitrary Python. Use `yaml.safe_load`.", n.lineno)

            # Class-5 ML model-file deserialization (OWASP LLM03 supply-chain, CWE-502): loaders that can
            # EXECUTE code when the loaded path/bytes are attacker-influenced. Gated on a tainted arg, so a
            # constant/pinned local artifact (the dev's own choice) is never flagged. Each loader keeps its
            # specific safe-mode guard; formats that cannot execute (safetensors / json / numpy without
            # allow_pickle / torch weights_only) are never flagged. Anchors: CVE-2024-5998 (FAISS pickle),
            # CVE-2025-1550/8747/9906 (Keras Lambda + safe_mode bypass).
            if taint_call(n, taint):
                ml = None  # (severity, detail)
                # Resolve the callee through this file's import aliases FIRST: `from joblib import load`,
                # `from numpy import load`, `load_model as lm` all map to their true module path. The
                # bare-method loaders then require the QUALIFIED name to resolve UNDER the real library, so a
                # `store.load_model()` on a local object (unresolvable) and `safetensors.torch.load_model` (the
                # SAFE loader, resolves under safetensors) are never mislabeled as a keras/FAISS RCE.
                qn_ml = qualify(name)
                seg_ml = set(qn_ml.split("."))
                qlast = qn_ml.rsplit(".", 1)[-1]  # loader method AFTER alias resolution (`lm` -> `load_model`)
                if qn_ml.endswith("joblib.load"):
                    ml = ("HIGH", "`joblib.load(...)` is pickle-backed — an attacker-influenced artifact is code execution. Require a pinned-hash local path or a non-pickle format.")
                elif qn_ml.endswith("torch.load") and "safetensors" not in seg_ml:
                    if _is_false(_kwarg(n, "weights_only")):
                        ml = ("HIGH", "`torch.load(..., weights_only=False)` unpickles arbitrary objects — an attacker-influenced checkpoint is code execution. Drop weights_only=False (default True since torch 2.6) or use safetensors.")
                    # bare torch.load / weights_only=True is safe-by-default on torch>=2.6 -> not flagged
                elif qn_ml.endswith(("numpy.load", "np.load")):
                    if _is_true(_kwarg(n, "allow_pickle")):
                        ml = ("HIGH", "`numpy.load(..., allow_pickle=True)` unpickles arbitrary objects from an attacker-influenced .npy/.npz — code execution. Drop allow_pickle=True (default False).")
                elif qlast == "load_model" and ({"keras", "tensorflow"} & seg_ml):
                    if _is_true(_kwarg(n, "safe_mode")):
                        ml = ("LOW", "Keras `load_model(...)` with safe_mode=True is only a PARTIAL guard — Lambda-layer bypasses exist (CVE-2025-1550/8747/9906). Prefer a non-executable export (SavedModel / weights-only).")
                    else:
                        ml = ("HIGH", "Keras `load_model(...)` runs a Lambda-layer payload from an attacker-influenced .keras/.h5 model — code execution. Set safe_mode=True (partial) and prefer a non-executable export.")
                elif qlast == "from_pretrained" and _kwarg(n, "trust_remote_code") is not None and (_is_true(_kwarg(n, "trust_remote_code")) or refs_taint(_kwarg(n, "trust_remote_code"), taint)):
                    ml = ("HIGH", "`from_pretrained(..., trust_remote_code=...)` executes the model repo's own Python on load — a literal True, or an attacker-influenced flag the caller can set True, is remote code execution. Set trust_remote_code=False and pin a vetted revision.")
                elif qlast in ("deserialize_from_bytes", "load_local") and ({"faiss", "langchain", "langchain_community"} & seg_ml):
                    ml = ("HIGH", f"FAISS `{qlast}(...)` is pickle-backed (CVE-2024-5998) — an attacker-influenced index is code execution. Require a pinned-hash local path.")
                if ml:
                    emit("deserialization", "CWE-502", ml[0], "Tool input selects or supplies a model loaded by an unsafe ML deserializer",
                         f"Attacker-influenced MCP input reaches `{name}(...)`. {ml[1]}", n.lineno)

            # NEW Rule B -- SSTI (CWE-1336): a tainted value is the TEMPLATE BODY (not a template VARIABLE)
            # of a LangChain/Jinja2 template. Rendering an attacker-controlled template is attribute-traversal
            # / code execution. The designed-safe use -- a CONSTANT template whose named variables are filled
            # from user data -- is NOT flagged (the template arg is a literal, so it never carries taint).
            # Anchor: CVE-2025-65106 (langchain-core PromptTemplate jinja2 attribute traversal). Sinks: Jinja2
            # `Template(source)` / `Environment().from_string(source)` (incl. the bare `from jinja2 import
            # Template; Template(x)` form via import-alias resolution), and LangChain `.from_template` /
            # `PromptTemplate(template=)`. Each accepts the body positionally or by keyword.
            tmpl_arg = None
            qn = qualify(name)
            # LangChain arms resolve the callee under the langchain family, so a `Widget.from_template()` on an
            # unrelated local object is not mislabeled as SSTI. (from_string keeps a file-level jinja2 gate: its
            # receiver is usually a local `env = Environment()`, which import-aliases cannot resolve.)
            lc = bool({"langchain", "langchain_core", "langchain_community"} & set(qn.split(".")))
            if last == "from_template" and lc:
                tmpl_arg = args[0] if args else _kwarg(n, "template")
            elif qn.endswith("jinja2.Template"):
                tmpl_arg = args[0] if args else (_kwarg(n, "source") or _kwarg(n, "template"))
            elif last == "from_string" and lib_imported("jinja2"):
                tmpl_arg = args[0] if args else (_kwarg(n, "source") or _kwarg(n, "template"))
            elif last in ("PromptTemplate", "ChatPromptTemplate") and lc:
                tmpl_arg = _kwarg(n, "template") or (args[0] if args else None)
            if tmpl_arg is not None and refs_taint(tmpl_arg, taint):
                emit("ssti", "CWE-1336", "HIGH", "Tool input is used as a template body (SSTI)",
                     f"Attacker-influenced MCP input is the TEMPLATE passed to `{name}(...)`, not a template variable — a crafted template performs attribute traversal / code execution (cf. CVE-2025-65106). Keep the template a trusted constant and pass user data only as named variables; a SandboxedEnvironment reduces but does not remove the risk.", n.lineno)

            # ReDoS (CWE-1333): attacker controls the regex PATTERN (first arg of re.compile/match/search/...).
            if RE_PATTERN_FUNC.match(last) and name.split(".")[0] in ("re", "regex") and args and refs_taint(args[0], taint):
                emit("redos", "CWE-1333", "HIGH", "Tool input is used as a regular-expression pattern",
                     f"Attacker-influenced MCP input is the pattern of `{name}(...)` — a crafted regex causes catastrophic backtracking (ReDoS), hanging the worker. Treat tool input as a literal (re.escape) rather than a pattern.", n.lineno)

            # cross-function forward (not into guards) — accumulated below, not emitted per site.
            if not is_sanitized(n):
                resolved = resolve_call(n.func, idx, caller_class=caller_class)
                if resolved and id(resolved[0]) not in visited:
                    cfn, cfile = resolved
                    params = fn_params(cfn)
                    key = id(cfn)
                    entry = _forwards.setdefault(key, {"cfn": cfn, "cfile": cfile, "params": params,
                                                        "seed": set(), "sql_seed": set(), "name": name})
                    for i, a in enumerate(args):
                        if i < len(params) and refs_taint(a, taint):
                            entry["seed"].add(params[i])
                            # If the caller is passing a raw-SQL-interpolated expression (f-string,
                            # %-format, or +-concat on a tainted value), inherit that "built-from-taint"
                            # status to the callee's parameter — otherwise `_execute_query(f"SELECT …")`
                            # followed by `cursor.execute(query)` is silently missed. Aggregating across
                            # ALL call sites to the same callee means a first visit with plain-string
                            # args does not lock the sql_seed to empty for later raw-SQL sites.
                            if raw_sql_arg(a) or (isinstance(a, ast.Name) and a.id in sql_built):
                                entry["sql_seed"].add(params[i])
                    for kw in n.keywords:
                        if kw.arg and refs_taint(kw.value, taint) and kw.arg in params:
                            entry["seed"].add(kw.arg)
                            if raw_sql_arg(kw.value) or (isinstance(kw.value, ast.Name) and kw.value.id in sql_built):
                                entry["sql_seed"].add(kw.arg)

    # Fire each cross-forward once with the UNION of seeds from every call site that reaches it.
    for entry in _forwards.values():
        if entry["seed"] and id(entry["cfn"]) not in visited:
            analyze_fn(entry["cfn"], entry["seed"], entry["cfile"], ctx, depth + 1, visited,
                       f"{via} -> {entry['name']}" if via else entry["name"],
                       sql_seed=entry["sql_seed"] or None)

    # secret exposure: whole os.environ (not os.environ['X'])
    _scan_environ(fn, where, label, file, out)


def _scan_environ(fn, where, label, file, out):
    seen = set()

    def mark_environ(scope):
        for n in ast.walk(scope):
            if isinstance(n, ast.Attribute) and n.attr == "environ" and dotted(n.value) == "os":
                seen.add(id(n))

    class V(ast.NodeVisitor):
        def visit_Subscript(self, node):
            # os.environ['X'] — reading ONE var is fine, not a dump
            if isinstance(node.value, ast.Attribute) and node.value.attr == "environ" and dotted(node.value.value) == "os":
                seen.add(id(node.value))
            self.generic_visit(node)

        def visit_Attribute(self, node):
            # os.environ.get("X") / .copy() / .keys() — a member access, not a whole-object dump
            if isinstance(node.value, ast.Attribute) and node.value.attr == "environ" and dotted(node.value.value) == "os":
                seen.add(id(node.value))
            self.generic_visit(node)

        def visit_keyword(self, node):
            # `env=os.environ` / `env={**os.environ, ...}` passed to a subprocess is NOT a client leak
            if node.arg == "env":
                mark_environ(node.value)
            self.generic_visit(node)
    V().visit(fn)
    for n in ast.walk(fn):
        if isinstance(n, ast.Attribute) and n.attr == "environ" and dotted(n.value) == "os" and id(n) not in seen:
            out.append({"id": "secret-exposure", "cwe": "CWE-200", "severity": "MEDIUM",
                        "title": f"Whole `os.environ` is used (secret exposure risk) in {where}",
                        "detail": f"The {label} uses the entire `os.environ` (not a single `os.environ['X']` / `os.getenv`). If returned, serialized, or sent, every secret leaks to the client.",
                        "file": file, "line": n.lineno, "handler": label})


# ---- unbounded input / resource exhaustion (CWE-770) -----------------------
# Seed: MCP TypeScript SDK GHSA-f897-62hf-6gxq — an HTTP transport read a request body / iterated a
# JSON-RPC batch with no size/length cap before parsing (memory exhaustion). Transport-level, so it
# is scanned structurally over every function in an MCP file, not only inside registered handlers.
SIZE_NAME = re.compile(r"(length|byte|size|bytes|len|total|count|received|read|accumulated)", re.I)
LIMIT_NAME = re.compile(r"(max|limit|cap|bound|threshold|quota)", re.I)
DISPATCH_FN = re.compile(r"(handle|dispatch|process|on_?message|route|execute|serve)", re.I)
RPC_MEMBER = {"method", "jsonrpc", "id", "params"}
GROW_METHOD = {"append", "extend", "concat"}  # NOT "write" — writing OUT drains a stream, not a read
STREAM_ATTR = re.compile(r"(stream|iter_any|iter_content|iter_chunked|iter_chunks|__aiter__)$", re.I)
# the iterated source of a request-body read (vs a file stream / DB cursor, out of scope)
REQ_SOURCE = re.compile(r"(req|request|incoming|socket|body|conn|stream|receive)", re.I)


def _is_size_side(n):
    if isinstance(n, ast.Call):  # len(x)
        return dotted(n.func).split(".")[-1] == "len"
    if isinstance(n, ast.Attribute):
        return bool(SIZE_NAME.search(n.attr))
    if isinstance(n, ast.Name):
        return bool(SIZE_NAME.search(n.id))
    return False


def _is_limit_side(n):
    if isinstance(n, ast.Constant):
        return isinstance(n.value, (int, float)) and n.value > 0
    if isinstance(n, ast.Name):
        return bool(LIMIT_NAME.search(n.id))
    if isinstance(n, ast.Attribute):
        return bool(LIMIT_NAME.search(n.attr))
    return False


def has_size_cap(fn):
    """A comparison of a size/len quantity against a positive numeric/limit value (`len(b) > MAX`,
    `size > 1_000_000`). `i < len(x)` is NOT one — the non-size side is a loop index."""
    for n in ast.walk(fn):
        if isinstance(n, ast.Compare) and n.ops and isinstance(n.ops[0], (ast.Lt, ast.LtE, ast.Gt, ast.GtE)):
            left, right = n.left, n.comparators[0]
            if (_is_size_side(left) and _is_limit_side(right)) or (_is_size_side(right) and _is_limit_side(left)):
                return True
    return False


def _grows_buffer(scope):
    for n in ast.walk(scope):
        if isinstance(n, ast.AugAssign) and isinstance(n.op, ast.Add):
            return True
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in GROW_METHOD:
            return True
    return False


def _accumulates_body(fn):
    for n in ast.walk(fn):
        if isinstance(n, ast.AsyncFor) and _grows_buffer(n):  # async for chunk in request.stream()
            src = dotted(n.iter.func) if isinstance(n.iter, ast.Call) else dotted(n.iter)
            if REQ_SOURCE.search(src):  # a request stream, not a file/DB async iterable
                return True
        if isinstance(n, ast.For) and _grows_buffer(n):
            it = n.iter
            if isinstance(it, ast.Call) and STREAM_ATTR.search(dotted(it.func)):
                return True
            if isinstance(it, (ast.Attribute, ast.Name)) and STREAM_ATTR.search(dotted(it)):
                return True
    return False


def _looks_like_dispatch(scope):
    nodes = scope if isinstance(scope, list) else [scope]
    for node in nodes:
        for n in ast.walk(node):
            if isinstance(n, ast.Call) and DISPATCH_FN.search(dotted(n.func)):
                return True
            if isinstance(n, ast.Attribute) and n.attr in RPC_MEMBER:
                return True
    return False


def _has_isinstance_list(fn):
    for n in ast.walk(fn):
        if isinstance(n, ast.Call) and dotted(n.func) == "isinstance":
            if len(n.args) == 2 and (dotted(n.args[1]) in ("list", "tuple")):
                return True
    return False


def _has_dispatch_iteration(fn):
    for n in ast.walk(fn):
        if isinstance(n, ast.For) and not isinstance(n, ast.AsyncFor) and _looks_like_dispatch(n.body):
            return True
        if isinstance(n, (ast.ListComp, ast.GeneratorExp)) and _looks_like_dispatch(n.elt):
            return True
    return False


# A JSON-RPC batch finding is only meaningful in JSON-RPC transport code; this gate keeps the detector
# off unrelated isinstance(x, list) + dispatch shapes (CLI commands, batch utilities).
RPC_FILE = re.compile(r"jsonrpc|json-rpc|JSONRPCMessage|-32700|-32600|-32603|CallToolRequest|is_initialize_request|StreamableHTTP", re.I)


def scan_unbounded(parsed):
    out = []
    for file, tree, src in parsed:
        if not is_mcp_file(src):
            continue
        is_rpc_file = bool(RPC_FILE.search(src))
        for fn in ast.walk(tree):
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            if has_size_cap(fn):
                continue
            if _accumulates_body(fn):
                out.append({"id": "unbounded-body", "cwe": "CWE-770", "severity": "HIGH",
                            "title": "Request body is accumulated without a size cap",
                            "detail": "An HTTP transport reads and accumulates a request body (an async stream / chunk loop) with no byte/length limit enforced before it is buffered or parsed. A single large request exhausts server memory (cf. MCP SDK GHSA-f897-62hf-6gxq). Cap the accumulated size and reject once exceeded.",
                            "file": file, "line": fn.lineno, "handler": "(HTTP transport)"})
            elif is_rpc_file and _has_isinstance_list(fn) and _has_dispatch_iteration(fn):
                out.append({"id": "unbounded-batch", "cwe": "CWE-770", "severity": "HIGH",
                            "title": "JSON-RPC batch is iterated without a length cap",
                            "detail": "A JSON-RPC batch (`isinstance(message, list)` → the message list) is dispatched element-by-element with no cap on the list length before processing. A huge batch array exhausts memory/CPU (cf. MCP SDK GHSA-f897-62hf-6gxq). Reject batches longer than a fixed maximum before iterating.",
                            "file": file, "line": fn.lineno, "handler": "(JSON-RPC transport)"})
    return out


# ---- entry -----------------------------------------------------------------

def collect_files(path):
    if os.path.isfile(path):
        return [path] if path.endswith(".py") else []
    out = []
    for root, dirs, files in os.walk(path):
        dirs[:] = [d for d in dirs if not _is_skip_dir(d)]
        for f in files:
            if f.endswith(".py") and not _is_test_file(f):
                out.append(os.path.join(root, f))
    return out


def _handler_params(fn):
    a = fn.args
    names = [p.arg for p in (getattr(a, "posonlyargs", []) + a.args + a.kwonlyargs)]
    if a.vararg:
        names.append(a.vararg.arg)
    if a.kwarg:
        names.append(a.kwarg.arg)
    return {n for n in names if n not in SKIP_PARAMS}


def _refs_param(expr, params):
    return any(isinstance(n, ast.Name) and n.id in params for n in ast.walk(expr))


def scan_prompt_structure(fn, file, label, out):
    """CWE-1427: tool/prompt input interpolated into a literal carrying chat-transcript role markers.
    Forged role lines in that input merge with the real transcript (history-spoofing / turn-structure
    injection). Precise by construction: requires BOTH a role-marker literal AND an interpolated handler
    parameter, so it does not fire on plain prompt text or on logging of trusted constants."""
    params = _handler_params(fn)
    if not params:
        return
    for node in ast.walk(fn):
        lit, tainted = "", False
        if isinstance(node, ast.JoinedStr):  # f-string
            lit = "".join(v.value for v in node.values if isinstance(v, ast.Constant) and isinstance(v.value, str))
            tainted = any(isinstance(v, ast.FormattedValue) and _refs_param(v.value, params) for v in node.values)
        elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format"
              and isinstance(node.func.value, ast.Constant) and isinstance(node.func.value.value, str)):
            lit = node.func.value.value
            tainted = any(_refs_param(a, params) for a in node.args) or any(_refs_param(k.value, params) for k in node.keywords)
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod) and isinstance(node.left, ast.Constant) and isinstance(node.left.value, str):
            lit = node.left.value  # printf-style "%s" formatting
            tainted = _refs_param(node.right, params)
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):  # "literal" + param concat
            parts = [node.left, node.right]
            lit = "".join(p.value for p in parts if isinstance(p, ast.Constant) and isinstance(p.value, str))
            tainted = any(not isinstance(p, ast.Constant) and _refs_param(p, params) for p in parts)
        if tainted and ROLE_MARKER.search(lit):
            out.append({"id": "prompt-structure-injection", "cwe": "CWE-1427", "severity": "MEDIUM",
                        "title": f"Untrusted input rendered into a chat-transcript structure in MCP {label}",
                        "detail": f"The {label} interpolates tool input into a string containing conversation role markers "
                                  f"(User:/Assistant:/system / chat-template tokens). Forged role lines in the input merge with "
                                  f"the real transcript — history-spoofing / turn-structure injection. Delimit or escape untrusted "
                                  f"content from the transcript structure (e.g. a fenced data block, never raw role-prefixed lines).",
                        "file": file, "line": getattr(node, "lineno", 0), "handler": label})
            return  # one per handler


def scan_project(path):
    parsed = []
    for f in collect_files(path):
        try:
            with open(f, "r", encoding="utf-8", errors="replace") as fh:
                src = fh.read()
        except OSError:
            continue
        try:
            parsed.append((f, ast.parse(src), src))
        except SyntaxError:
            continue
    idx = build_index([(f, t) for f, t, _ in parsed])
    idx["__imports__"] = {f: build_imports(t) for f, t, _ in parsed}  # per-file import facts for sink gating
    fastapi_mcp = any(re.search(r"fastapi[_-]?mcp|FastApiMCP", s) for _, _, s in parsed)
    autogen = any(re.search(r"\b(py)?autogen\b", s) for _, _, s in parsed)
    out = []
    out.extend(scan_unbounded(parsed))  # transport-level unbounded body / JSON-RPC batch (CWE-770)

    def run_handler(node, file, idx, out, kindhint=None):
        kind = kindhint or is_handler(node, allow_fastapi=fastapi_mcp, allow_autogen=autogen)
        if not kind:
            return
        k = "resource" if "resource" in kind else ("prompt" if "prompt" in kind else "tool")
        label = f'{k} "{node.name}"'
        for s in meta_strings(node):
            if INVISIBLE.search(s):
                out.append({"id": "tool-poisoning", "cwe": "CWE-94", "severity": "HIGH",
                            "title": f"Hidden (invisible-unicode) text in the tool description in MCP {label}",
                            "detail": f"The {label} docstring/description contains zero-width / bidi / unicode-tag characters — a hidden channel for model instructions (tool poisoning).",
                            "file": file, "line": node.lineno, "handler": label})
                break
            if INJECTION.search(s):
                out.append({"id": "tool-poisoning", "cwe": "CWE-94", "severity": "HIGH",
                            "title": f"Prompt-injection instructions in the tool description in MCP {label}",
                            "detail": f'The {label} docstring/description contains model-directed instructions ("{s[:60].strip()}…") — a malicious or rug-pulled server steering the client model.',
                            "file": file, "line": node.lineno, "handler": label})
                break
        scan_prompt_structure(node, file, label, out)  # CWE-1427 turn-structure (history-spoof) injection
        analyze_fn(node, handler_sources(node, fastapi=fastapi_mcp), file, {"idx": idx, "out": out, "label": label}, 0, set(), "")

    for file, tree, src in parsed:
        if not is_mcp_file(src):
            continue
        # CrewAI / LangChain class tools: a BaseTool subclass' _run / _arun method is the handler
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef) and any(BASE_TOOL.search(dotted(b)) for b in node.bases):
                for m in node.body:
                    if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef)) and m.name in ("_run", "_arun"):
                        run_handler(m, file, idx, out, kindhint="tool")
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                run_handler(node, file, idx, out)
    return out


def main():
    if len(sys.argv) < 2:
        print("usage: mcpscan.py <file.py | project-dir>", file=sys.stderr)
        sys.exit(2)
    json.dump(scan_project(sys.argv[1]), sys.stdout)


if __name__ == "__main__":
    main()
