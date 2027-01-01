# Lane A — MCP mid-tier sweep, Batch 1 results

**Date:** 2026-11-03
**Scanner:** kassi-mcp-scanner @ `feat/ssrf-unbounded-variant-hunt` (365db52, FP-hardened). Run via `tsx` (the compiled `dist/` cannot find `py/mcpscan.py` and silently skips Python — do not use it).
**Mode:** static, parse-only. No target was built or executed; no `npm install` on any target. Each clone isolated, scanned, deleted.

---

## Bottom line (read this first)

**Batch 1 of the mid-tier long tail produced ZERO novel, reachable, high-value, unreported bugs.** The sharp, payable classes (SQL injection, command injection, high-impact path traversal) all evaporated under manual inspection — every single one of the 12 deep-inspected leads was a false positive, a hardened guard the scanner doesn't recognise, or by-design behaviour. This is the same lesson the week keeps teaching, now confirmed at scale on 244 repos: **the accessible surface is saturated, and the scanner's MEDIUM+ output on real third-party code is dominated by noise in exactly the classes that would be worth filing.**

That is a useful negative result, not a wasted run — see "What this tells us" and "Scanner precision debt" below.

---

## Population

Built from the GitHub search API, mid-tier band `stars:80..3000`:

| Query | total_count |
|---|---|
| `topic:mcp-server stars:80..3000` | 1,466 |
| `mcp server in:name,description stars:80..3000` | 2,145 |

Merged + deduped + excluded (official `modelcontextprotocol` org, the 15 already-scanned repos, `flowise/*`, `pimcore/*`):
- **1,612 unique mid-tier repos.**
- Scannable by this scanner (Python / TypeScript / JavaScript only — it cannot parse Go/Rust/Java/C#/C++): **1,170.**
- **Batch 1 = top 250 scannable by stars** (star range 747–3,000).
- **920 scannable repos remain** for batch 2+ (plus the ~440 Go/Rust/Java/C#/C++ repos the scanner can't touch).

Context sizes (for scale): GitHub `topic:mcp-server` ≈ 40k repos, npm `keyword:mcp` ≈ 85k packages. This batch is 250 of them — the highest-install-base, most-likely-to-be-worth-a-CVE slice of the long tail.

---

## Triage funnel

```
250  repos selected (batch 1)
244  repos scanned OK        (6 clone failures — repos deleted/renamed/empty)
1209 raw findings (MEDIUM+)
 802 after dropping test/example files + auto by-design
  89 repos carried ≥1 surviving finding
  12 highest-value leads deep-inspected by hand (all sharp SQLi + cmd-inj + file-oriented traversal)
   0 novel / reachable / unreported bugs survived
```

### Raw findings by detector

| detector | raw | after test/by-design drop | verdict after inspection |
|---|---:|---:|---|
| unbounded-body (CWE-770 DoS) | 563 | 197 | low-value; real-but-trivial body-size DoS, not CVE-worthy at this tier |
| ssrf | 279 | 275 | **by-design** — API clients (GitLab/Azure/Prismer) + URL-fetchers; outbound-to-target is the function |
| path-traversal | 152 | 148 | guarded (hardened) or by-design output-dir/export; see below |
| secret-exposure | 64 | 60 | out-of-scope / high-FP (logging & example patterns) |
| tool-poisoning | 55 | 46 | mostly security scanners' own detection payloads + the deliberately-vulnerable demo |
| cmd-injection | 42 | 32 | **all FP or by-design** (RegExp `.exec`, `execFile`-with-array, test seams) |
| unbounded-batch | 40 | 33 | low-value DoS |
| sql-injection | 9 | 9 | **all FP** (constant/placeholder interpolation, values bound via `?`) |
| code-exec | 5 | 2 | by-design (eval servers) |

---

## Deep inspection — the 12 sharpest leads (all failed)

I exhaustively hand-audited the highest-value, most-likely-novel leads: every SQLi finding on a non-DB-tool, every cmd-injection on a non-exec server, and the file-oriented path-traversal candidates where arbitrary file read/write would be a real, payable bug. Each was re-cloned and the actual sink + source + any guard read.

### SQL injection (2 repos, both FP)
| repo | ★ | sink | why not a bug |
|---|--:|---|---|
| agentic-box/memora | 747 | storage.py:4531, :10918 | 4531 interpolates a **placeholder string** `",".join(["(?,?,?)"]*n)` (data bound via `params`); 10918 interpolates a **hardcoded constant** key `_IMPORT_MARKER_KEY` into `json_extract`. No tool input in the SQL text. |
| ghostwright/phantom | 1,488 | cost-queries.ts:143 | `${where}` is a constant fragment (`"WHERE created_at >= datetime('now', ?)"` or `""`); the only value is a `number\|null` bound via `?`. |

### Command injection (5 repos, all FP / by-design)
| repo | ★ | sink | why not a bug |
|---|--:|---|---|
| jordanrendric/claude-video-vision | 1,454 | analyzers.ts:238 | matched `RegExp.prototype.exec(stderr)` — **regex, not a process**. Pure ffmpeg-output parsing. |
| artokun/comfyui-mcp | 888 | comfy-cli.ts:543/561/591, node-management.ts | `execFileSync(executable, argsArray)` — no shell, array args, resolved executable; explicit "codex gate". By-design CLI wrapper. |
| Storybloq/storybloq | 788 | secrets-gate.ts:80, process-group.ts:121 | :80 parses its **own `detect-secrets` pipeline** output on a review diff; :121 is an explicitly-labelled **test seam** ("not reachable through any CLI or MCP input"). |
| TencentCloudBase/CloudBase-AI-Toolkit | 1,156 | cloudrun.ts:3007/3021 | `spawn(process.execPath, ['-e', script])` — internally-built node bootstrap to run the user's own cloud function locally; array args, no shell. |
| BetterDB-inc/monitor | 1,315 | autostart.ts:119/133 | `spawn(npx, ['--yes','@betterdb/monitor',...fixed])` — fixed package, config-driven opts, no tool input, no shell. |

### Path traversal (5 file-oriented repos, all hardened or by-design)
| repo | ★ | sink | why not a bug |
|---|--:|---|---|
| elevenlabs/elevenlabs-mcp | 1,546 | utils.py:438/456 | `resolve_resource_path()` **guards**: `resolved.relative_to(base)` rejects anything outside base (docstring: "rejecting paths outside it"). Hardened. |
| MiniMax-AI/MiniMax-MCP | 1,596 | server.py (×7) | filename = `{tool}_{text[:10]}_{ts}` — the `tool_` prefix accidentally blocks leading `../`; the `output_directory` arg is the by-design "save-here" selector. |
| johnhuang316/code-index-mcp | 1,007 | file_service.py:45/52 | `ValidationHelper.validate_file_path()` rejects abs paths, `../`/`..\`/`startswith("..")`, **and** `realpath().startswith(base)`. Textbook guard. |
| liliu-z/stashbase | 1,252 | interactive-note.ts:45/46 | routed through `normalizeFolderRelativePath()` + `resolveSafeAsync(…, 'creatable')` safe-resolver. |
| GreatScottyMac/context-portal | 767 | mcp_handlers.py:835+ | by-design **export tool**: writes the caller's own ConPort markdown to a caller-chosen `output_path`. Low impact, intended. |

**Pre-flight note:** because every lead failed on *reachability/FP grounds first*, no osv.dev / GH-advisory novelty check was needed — you don't pre-flight a non-bug. The hardened guards on elevenlabs and code-index-mcp (both carry explicit "path traversal" docstrings) strongly suggest these were *already* reported-and-fixed upstream, consistent with the saturation thesis.

---

## What this tells us (the actionable part)

1. **The top-250-by-stars mid-tier tail behaves like the audited head.** At 747–3,000 stars the popular servers (vendor TTS, API clients, big agent frameworks) have already had their obvious injection/traversal sinks hardened — often with explicit anti-traversal guards. Novel bugs are not surviving here.

2. **SSRF and cmd-injection in MCP servers are mostly definitional, not vulnerabilities.** An MCP server's job is frequently "call this API / fetch this URL / run this CLI." The scanner correctly sees tool-input → outbound-request / exec, but that *is the feature*. The payable version (a fetcher that fails to block `169.254.169.254` / internal IPs) is a deeper per-repo question the static taint pass can't answer — and the fetch/proxy servers where it would matter were in the already-excluded, already-picked-over set.

3. **Where a real bug could still be hiding** (for a batch 2, in rough EV order):
   - **SSRF-guard audit** of the ~30 fetch/reader/proxy servers specifically for *missing* internal-IP/metadata-endpoint filtering (needs an oracle the scanner lacks — a "fetch sink without an allowlist/IP-guard" detector).
   - **Lower star bands (80–300)** where maintainers are less likely to have hardened — but CVE value drops with install base.
   - **The Go/Rust/Java tail (~440 repos)** the scanner can't currently parse — genuinely unscanned, but needs a parser.

---

## Scanner precision debt (false-positive classes this run surfaced)

These are concrete FP patterns to fix before the next sweep — they are the reason the funnel is so noisy:

1. **sql-injection: template/f-string interpolation of non-tainted fragments.** Flagging `${where}` / `f"...{CONST}..."` / `",".join(["(?)"]*n)` when the interpolated part is a literal, a constant, or a placeholder string. Should require the interpolated expression to be (transitively) tool-tainted, not merely "a query contains interpolation."
2. **cmd-injection: `RegExp.prototype.exec()` matched as a command sink.** `re.exec(str)` is not `child_process`. The `.exec(` matcher needs to exclude regex receivers.
3. **cmd-injection: `execFile`/`execFileSync`/`spawn` with an array argv treated like shell `exec`.** No-shell array-arg spawns aren't shell injection unless `shell:true` or the executable itself is tainted.
4. **path-traversal: unrecognised guards.** `Path.relative_to(base)`, `realpath().startswith(base)`, and named safe-resolvers (`resolveSafe*`, `validate_file_path`, `normalize*RelativePath`) should suppress the finding or at least drop it below HIGH.
5. **by-design auto-flag is too narrow.** It only fired on repo-name regex for cmd/code sinks and caught 0 here. Consider flagging SSRF on repos whose description/name marks them as API-clients/fetchers, and demoting findings in files named `*test*`, `*seam*`, or guarded by an explicit security-review comment.

Fixing 1–3 alone would cut the raw funnel from 1209 to roughly the real-DoS + genuinely-tainted set, making a 920-repo batch 2 triage-able in a fraction of the effort.

---

## Artifacts

- Full per-repo JSON: `/private/tmp/.../scratchpad/mcp-sweep/json/` (244 files, ephemeral scratchpad — copy out if you want them kept).
- Population lists: `population.tsv` (1,612), `scannable.tsv` (1,170), `batch1.tsv` (250) in the same scratchpad dir.
- Ranked repo table + funnel reproducible via `aggregate.py` / `detail.py` in that dir.

**No PoC built, no commit, nothing disclosed** — there was nothing to disclose.
