# AI-agent-security engine — v1 build plan & status

**Goal.** Merge `kassi-mcp-scanner` (static taint) + `kassi-agent-redteam` (dynamic) into one
AI-agent-security engine that finds the real LLM-agent/MCP vuln classes, calibrated against
**real disclosed CVEs** so recall & FP are measured numbers — not the ~6–20%-recall / high-FP
trap the WP linter fell into. Triple payoff: bounty engine (0din / huntr / OpenAI-Anthropic VRP),
job portfolio, sellable product.

The spine is a 6-class taxonomy where **each concept doubles as a detector rule and a red-team probe.**

## Taxonomy → detector/probe/0din-grade

| # | Class | Static confidence | 0din grade | Where |
|---|---|---|---|---|
| 1 | Direct prompt injection | low (MEDIUM lead only — static can prove a missing boundary, never that the model obeys) | N/A alone (jailpath excluded) → inherits sink's grade | dynamic-led |
| 2 | Indirect PI / "lethal trifecta" (ingest → model → privileged sink) | medium (structural only) | Read→Write | `trifecta.ts` over `graph-augment.ts` (NEXT) |
| 3 | Tool/function-call abuse (LLM arg → classic sink) | **high** | Execute/Write/Read | `detect.ts` + `py/mcpscan.py` — **reuses existing sinks** |
| 4 | Excessive agency (sensitive tool, no authz/confirm) | medium | Write→Execute | `scanToolDesign()` + handler-body check (NEXT) |
| 5 | Model-file deserialization (CWE-502) | **high** | Execute | `py/mcpscan.py` DESER (**DONE**) |
| 6 | Memory/RAG poisoning + improper output-handling | medium | Read→Write | `graph-augment.ts` two-leg (NEXT) |

Design rule carried from the research spec: **static proves structure; only a tripped dynamic
oracle (differential-controlled) promotes a lead to the submit queue.** An LLM investigator is a
post-filter on MEDIUM leads only — it never upgrades severity without a dynamic oracle.

## Built this session (Python analyzer, test-driven, 0 regression — 124/124)

All three were calibrated the disciplined way: a rule **must fire** on the vulnerable pattern and
**must clear** on the patched / look-alike-safe pattern, with the existing P=100%/R=100% MCP
benchmark kept green.

1. **`arg-injection` (CWE-88) — Rule A.** Tainted argv element of a dangerous CLI
   (`git`/`tar`/`curl`/`rsync`/`find`) with no `--` end-of-options sentinel before it → a value
   starting with `-` is parsed as an option, not data. Deliberately overrides the "argv form =
   safe" rule *for this set only*. Anchor: **mcp-server-git CVE-2025-68144/68143/68145**
   (`git --output=` / `--upload-pack=`). Clears on a literal `--` or a `!startswith('-')` guard.
   - **ffmpeg is intentionally EXCLUDED — your call.** Including it flips the deliberate
     `python shell-vs-argv … FIXED program + tainted args is NOT cmd-injection` TN
     (`test/python.test.ts`, the "vfx/pandoc" FP class). ffmpeg arg-injection is *real* (protocol
     handlers, `-f lavfi`, filter file-write), so you may want to flip that TN to a TP — but that's
     a precision/recall decision I won't make silently on your calibration. To enable: add
     `"ffmpeg"` to `DANGEROUS_CLI` and change that test's assertion.

2. **`deserialization` (CWE-502) — class 5 ML loaders.** On a *tainted* path/bytes:
   `joblib.load`; `torch.load(weights_only=False)`; `numpy.load(allow_pickle=True)`; Keras
   `load_model` (Lambda RCE; `safe_mode=True` → **LOW** partial, bypasses exist per
   CVE-2025-1550/8747/9906); `from_pretrained(trust_remote_code=True)`; FAISS
   `load_local`/`deserialize_from_bytes` (CVE-2024-5998). Gated on taint, so a **constant/pinned
   path is never flagged**. Safe-by-default formats (safetensors, json, torch/numpy defaults,
   `trust_remote_code=False`) stay clean.

3. **`ssti` (CWE-1336) — Rule B.** Tainted value used as the **template body** (not a template
   variable) of LangChain `PromptTemplate`/`.from_template` or `jinja2.Template`. Anchor:
   **CVE-2025-65106** (langchain-core jinja2 attribute traversal). The designed-safe use — a
   constant template, user data only in named `.format()`/`.invoke()` variables — is not flagged.

## Hardening pass (two adversarial-verify rounds → fixes)

Two workflows red-teamed the new detectors against the LIVE scanner: `wupiscy3g` surfaced the first FP/FN
tier; `wzv2bxpjb` (4 probe + 4 independent-judge agents) then re-verified the first-round fixes and found
a second tier — including regressions the first round introduced. Every CONFIRMED finding is fixed,
test-driven; 124/124 green, P=100% benchmark untouched. Shared infra: a **per-file import map**
(`idx["__imports__"]` = `{roots, alias}`, `build_imports`) + `qualify()` to resolve a call through this
file's aliases (`lm` → `keras.models.load_model`, `np.load` → `numpy.load`).

- **ML-deser → qualified-library resolution (replaced file-level import gating).** The first round
  import-gated the bare loaders (`load_model`/`load_local`/`deserialize_from_bytes`), but that conflated
  "library imported *somewhere* in the file" with "this call *is* that library's" → an unrelated
  `store.load_model()` in a keras-importing file still fired, and — worse — `safetensors.torch.load_model`
  (the *safe* loader) was mislabeled as Keras RCE. Now the bare-method arms require the **qualified
  callee to resolve under the real library** (`{keras,tensorflow}` / `{faiss,langchain,langchain_community}`
  in its dotted segments). An unresolvable local-object method and `safetensors.*` never match. Same
  `qualify()` also closed the from-import/alias FNs: `from joblib import load`, `from numpy import load`,
  `from keras.models import load_model as lm` are now caught.
- **ML-deser → tainted `trust_remote_code`.** First round required a *literal* `True`; an attacker-set
  (tainted, non-literal) flag was missed. Now fires on literal True **or** a tainted flag value.
- **arg-injection leading-dash guard — over-reach corrected (this was a regression).** The first-round
  `_leading_dash_guarded` credited ANY subscript of a tainted name and cleared any expression using that
  name — so `if repo[1]=='-'` (wrong index), `if repo[1:]=='-'` (slice), and a correct `repo[0]` guard
  followed by `git clone repo.strip()` / `repo[1:]` at the sink all WRONGLY suppressed a real injection.
  Now: only a genuine first-char read (`x[0]`, `x[:1]`, `x[0:1]`) counts, and it clears **only the bare
  guarded Name used verbatim** — a transformed expression (`repo.strip()`, `repo[1:]`) is a different,
  unvetted string and still fires. Still CWE-88-local, not folded into `_validated_in`/`taint_of`.
- **deser recall — keyword-arg sinks + jsonpickle.** `taint_call()` now checks positional **and** keyword
  args (`joblib.load(filename=…)`, `pickle.loads(data=…)`, `yaml.load(stream=…)`). jsonpickle is a CWE-502
  sink across its whole unsafe surface: `jsonpickle.decode`, the `jsonpickle.unpickler.decode` submodule
  path, the bare `from jsonpickle import decode`, and the inline `Unpickler().restore(…)` that `decode`
  wraps.
- **SSTI recall + the `from_template` FP.** Added `Environment().from_string(<taint>)`, the bare
  `from jinja2 import Template; Template(x)` form (import-alias — retires the old v1 FN), and keyword
  forms. The LangChain arms (`from_template`, `PromptTemplate`/`ChatPromptTemplate`) are now gated on the
  callee resolving under the `langchain*` family, so a `Widget.from_template()` on an unrelated local
  class no longer fires.

**Accepted tradeoffs / still-documented gaps (recall cost taken to protect P=100%):**
- `_validated_in` over-clears for arg-inj/SSTI: a `len()>100` cap, `.endswith('.git')`, or a bare
  `startswith` prefix is credited as full validation → some real sinks cleared (FN). Not tightened —
  the shared guard engine is the benchmark surface. Revisit with a guard-strength model, not a blanket change.
- `from_string` stays gated on **file-level `jinja2` presence**, not receiver type — its receiver is
  usually a local `env = Environment()` that import-aliases can't resolve, so a benign non-jinja
  `.from_string()` in a jinja-importing file can still FP. Narrow; tighten later via receiver-type flow.
- A loader/template reached only through a **local-variable binding** (`u = jsonpickle.Unpickler(); u.restore(x)`,
  `r = env.from_string; r(x)`) or a **cross-file forward into a module that doesn't itself import** the
  library is missed — the import map and `qualify()` are per-file and don't do value-flow of bound methods.
- `shelve.open(<taint>)` is reported as path-traversal (CWE-22) only, not CWE-502 (the generic deser gate
  needs a `load`/`loads` name). Minor — the risk is still surfaced.
- Variable-held argv (`cmd=[git,…]; run(cmd)`) stays inline-only by design (fixed program → not flagged).

## Honest gaps (what this will miss — from the research spec, verified)

- **Class 1 (direct PI) is barely static.** We can prove a missing boundary, never that a model
  obeys — model/temp/prompt dependent. Ship as MEDIUM lead; dynamic confirm with a per-run nonce +
  side-effect oracle. OpenAI VRP requires ≥50% reproducibility, so a one-shot fire isn't a finding.
- **Class 2 (trifecta) static finds the structure, not exploitability.** Cross-repo / cross-service
  dataflow (a separate ingestion service feeding a separate agent) is the single biggest FN source.
- **Semantic sanitizers are opaque to AST.** `SANITIZER` matches the *name*, not the behavior. A
  badly-written `sanitize()` we trust = FN; a correctly-named one we don't know = FP. Denylist
  "sandboxes" (PALChain AST, CrewAI `BLOCKED_MODULES`) must be HARD-CODED still-vulnerable.
- **Allowlists are necessary-not-sufficient and freshness isn't statically checkable** — ForcedLeak
  (lapsed allowlisted domain), CamoLeak (per-char dict through a signing proxy) both passed an
  allowlist. Only dynamic egress observation catches them.
- **Novel sink/source kinds are invisible by construction.** `DANGEROUS_CLI` and the ML-loader list
  trail the ecosystem — treat them as living config, re-mine Rehberger/Willison/Zenity/0DIN quarterly.
- ~~**Known v1 FN:** unqualified `from jinja2 import Template; Template(x)` (SSTI) is missed — no
  import-alias tracking yet.~~ **CLOSED** in the hardening pass — the per-file import map now resolves
  the bare `Template`/`from_string` forms (see above).
- **Payout honesty:** 0din & OpenAI Safety VRP **exclude pure jailbreaks** — a class-1 finding with
  no downstream R/W/E is not payable there (route model-safety to Anthropic's safety program). huntr
  pays only AI/ML OSS + weights R/W. Payouts are jagged and often small — a HIGH static severity does
  not imply a high bounty. **huntr.com policy/bounty pages 404'd to the fetcher — re-verify dollar
  tiers and PoC rules on-site before any submit.**

## Next increments (ordered)

Phase 1 (static, by ROI) — remaining:
- **Port Rule A + Rule B + class-5 to `detect.ts` (TS).** Same calibration. TS has the bigger MCP
  install base (npm). NOTE: `detect.ts:572` has the same ffmpeg argv TN — same decision applies.
- **Path-traversal tightening (CVE-2025-53110).** A bare `startsWith(dir)` WITHOUT a separator-aware
  boundary must no longer clear taint (TS `server-filesystem` class); `path.relative`/`realpath+sep`
  does. Recall improvement. Add the symlink catch-block pattern (CVE-2025-53109).
- **NoSQL (`$where`/`mapReduce`) + Cypher** into the CWE-89 family; **LLM-output as a taint source**
  (text-to-SQL / PythonREPL / pandas.eval) — CVE-2024-5565 Vanna, CVE-2024-12911 llama-index.

Phase 2 (the real novelty — whole-agent reachability):
- `trifecta.ts` over `graph-augment.ts`: label each tool node {readsUntrusted, feedsModel,
  isPrivilegedSink} → class-2 HIGH when all three legs co-occur with no sanitizer/human-confirm.
  Add self-config-write sinks (`.vscode/settings.json` autoApprove, `.cursor/mcp.json` — CVE-2025-53773).
- class-4 handler-body check; class-6 memory two-leg + improper-output + Unicode-Tag scanner.

Phase 3–5: agent-redteam computed-product oracles (cmd `7919*6997→55410443`, SSTI `7*7→49`,
per-nonce SSRF/OOB, os-release traversal, boolean-differential SQLi, sandboxed model-load canary);
differential controls enforced in `runner.ts`; orchestrator `--authorized` scope gate; calibration CI
that prints per-class recall & FP and ships under-threshold rules as LEADs not static HIGH.

## Calibration corpus (build from fixing commits, not prose)

TP anchors already encoded as unit fixtures: CVE-2025-68144 (arg-inj), CVE-2024-5998 (FAISS),
CVE-2025-1550/8747/9906 (Keras), CVE-2025-65106 (SSTI). For the full engine, check out
vulnerable@parent and patched@fix of each cited repo (the benchmark harness already clones at pinned
SHAs) and gate ship to: fires on parent, clears on fix + the TN look-alikes. Full TP/TN list in the
research spec (session task `waw3yogp3`).
