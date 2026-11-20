// Labeled benchmark corpus for kassi-mcp-scanner.
//
// Each case names ONE labeled fact about a specific (repo, commit, file:line, detector-class)
// tuple — either "scanner MUST flag this" (label "TP") or "scanner MUST NOT flag this" (label
// "FP"). The rest of the repo is unlabeled and ignored by the scorer; this keeps labels focused
// and precision/recall well-defined over the labeled subset.
//
// FP cases: 12 from sweep-findings/batch1-results.md, hand-audited 2026-11-03.
// TP cases: publicly disclosed MCP CVEs cloned at the pre-fix commit.
//
// Commit SHAs are pinned so runs stay reproducible across repo updates. `freeze.ts` can
// refresh a SHA to current HEAD when a case's labeled fact still holds there.

export type Label = "TP" | "FP";

export type Case = {
  id: string;                // stable, descriptive slug
  label: Label;
  repo: string;              // owner/name (GitHub)
  sha: string;               // 12-char short SHA or full SHA
  // Exactly one labeled fact per case. The scanner's output is reduced to
  // (file.endsWith(path), line === line, finding.id === detector) and scored.
  path: string;              // file path relative to repo root (suffix match: endsWith)
  line: number;              // 1-indexed source line
  detector: string;          // finding.id in the scanner's JSON output
  cve?: string;              // optional CVE id for TP cases
  note: string;              // short explanation for labelers; appears in run reports
};

export const CORPUS: Case[] = [
  // ─────────────────────────────────────────────────────────────────────────
  // False positives — the 12 hand-audited dead ends from batch1, 2026-11-03.
  // ─────────────────────────────────────────────────────────────────────────
  {
    id: "fp-agentic-box-memora-sqli-4531",
    label: "FP",
    repo: "agentic-box/memora",
    sha: "442ca1b4ef49",
    path: "storage.py",
    line: 4531,
    detector: "sql-injection",
    note: "Interpolates '(?,?,?)' placeholder string, not values; values bound via params.",
  },
  {
    id: "fp-agentic-box-memora-sqli-10918",
    label: "FP",
    repo: "agentic-box/memora",
    sha: "442ca1b4ef49",
    path: "storage.py",
    line: 10918,
    detector: "sql-injection",
    note: "Hardcoded constant _IMPORT_MARKER_KEY in json_extract; no tool input in SQL text.",
  },
  {
    id: "fp-ghostwright-phantom-sqli-143",
    label: "FP",
    repo: "ghostwright/phantom",
    sha: "f8c7ab42d885",
    path: "cost-queries.ts",
    line: 143,
    detector: "sql-injection",
    note: "${where} is a constant literal fragment; only value is bound via '?'.",
  },
  {
    id: "fp-jordanrendric-cvv-cmdinj-238",
    label: "FP",
    repo: "jordanrendric/claude-video-vision",
    sha: "4a4f99016f24",
    path: "analyzers.ts",
    line: 238,
    detector: "cmd-injection",
    note: "RegExp.prototype.exec(stderr) — regex, not child_process.",
  },
  {
    id: "fp-artokun-comfyui-mcp-cmdinj-543",
    label: "FP",
    repo: "artokun/comfyui-mcp",
    sha: "f4c4077c257d",
    path: "comfy-cli.ts",
    line: 543,
    detector: "cmd-injection",
    note: "execFileSync(executable, argsArray) — no shell, array argv, resolved executable.",
  },
  {
    id: "fp-storybloq-cmdinj-80",
    label: "FP",
    repo: "Storybloq/storybloq",
    sha: "f0b4c08e3a15",
    path: "secrets-gate.ts",
    line: 80,
    detector: "cmd-injection",
    note: "Parses its own detect-secrets pipeline output on a review diff; no tool input.",
  },
  {
    id: "fp-tencentcloudbase-cmdinj-3007",
    label: "FP",
    repo: "TencentCloudBase/CloudBase-AI-Toolkit",
    sha: "a2ced360d4c6",
    path: "cloudrun.ts",
    line: 3007,
    detector: "cmd-injection",
    note: "spawn(process.execPath, ['-e', script]) — bootstraps user's cloud fn locally, array args.",
  },
  {
    id: "fp-betterdb-monitor-cmdinj-119",
    label: "FP",
    repo: "BetterDB-inc/monitor",
    sha: "7440ec491c0f",
    path: "autostart.ts",
    line: 119,
    detector: "cmd-injection",
    note: "spawn(npx, ['--yes', '@betterdb/monitor', ...fixed]) — no tool input, no shell.",
  },
  {
    id: "fp-elevenlabs-path-438",
    label: "FP",
    repo: "elevenlabs/elevenlabs-mcp",
    sha: "c6dc1688ead5",
    path: "utils.py",
    line: 438,
    detector: "path-traversal",
    note: "resolve_resource_path() guards via resolved.relative_to(base); hardened.",
  },
  // MiniMax removed from the FP side: the labelled fact ("scanner should not fire on server.py")
  // was too broad — the batch1 audit covered one by-design pattern in a 700-line file whose other
  // tools do real path-forming from tool input. A whole-file FP label would conflate real findings
  // with the single hardened case. Add a per-line FP for the specific by-design case if we want it
  // back in the corpus.
  {
    id: "fp-code-index-mcp-path-45",
    label: "FP",
    repo: "johnhuang316/code-index-mcp",
    sha: "d395cbf99e8e",
    path: "file_service.py",
    line: 45,
    detector: "path-traversal",
    note: "ValidationHelper.validate_file_path rejects abs, ../, and realpath().startswith(base).",
  },
  {
    id: "fp-stashbase-path-45",
    label: "FP",
    repo: "liliu-z/stashbase",
    sha: "e0df0cf2474a",
    path: "interactive-note.ts",
    line: 45,
    detector: "path-traversal",
    note: "Routed through normalizeFolderRelativePath + resolveSafeAsync 'creatable' resolver.",
  },

  // ─────────────────────────────────────────────────────────────────────────
  // True positives — publicly disclosed MCP CVEs, cloned at pre-fix commit.
  // For CVEs whose maintainer never shipped a fix, HEAD is used because the
  // primitive is still live there.
  // ─────────────────────────────────────────────────────────────────────────
  {
    id: "tp-godot-mcp-cve-2026-25546",
    label: "TP",
    repo: "Coding-Solo/godot-mcp",
    sha: "90b907a472e3",              // parent of fix 96fe4f78c95a ("switch to execFile")
    path: "src/index.ts",
    line: 528,
    detector: "cmd-injection",
    cve: "CVE-2026-25546",
    note: "projectPath interpolated into shell string, passed to execAsync.",
  },
  {
    id: "tp-aws-mcp-cve-2026-5059",
    label: "TP",
    repo: "RafalWilinski/aws-mcp",
    sha: "6dfb4160159b",              // HEAD; never fixed
    path: "index.ts",
    line: 160,
    detector: "code-exec",
    cve: "CVE-2026-5059",
    note: "User `code` wrapped and passed to vm.runInContext — RCE by design.",
  },
  {
    id: "tp-cmdexec-cve-2026-7593",
    label: "TP",
    repo: "Sunwood-ai-labs/command-executor-mcp-server",
    sha: "351476e24b4a",              // HEAD; allowlist is config-driven, bypass-prone
    path: "src/index.ts",
    line: 108,
    detector: "cmd-injection",
    cve: "CVE-2026-7593",
    note: "Tool-provided `command` passed to execAsync; allowlist bypass via shell metachars.",
  },
  {
    id: "tp-awesome-cursor-cve-2026-7629",
    label: "TP",
    repo: "kleneway/awesome-cursor-mpc-server",
    sha: "90f5809117fc",              // HEAD; never fixed
    path: "src/tools/codeReview.ts",
    line: 25,
    detector: "cmd-injection",
    cve: "CVE-2026-7629",
    note: 'folderPath interpolated into `git -C "${folderPath}" diff` passed to execSync.',
  },
  {
    id: "tp-codereview-repomix-path",
    label: "TP",
    repo: "crazyrabbitLTC/mcp-code-review-server",
    sha: "ac4f28172497",              // HEAD; adjacent to CVE-2026-7628 (Repomix handler)
    path: "llm/processor.ts",
    line: 47,
    detector: "path-traversal",
    note: "Tool input reaches filesystem path sink via reviewCodeFromRepomix→processRepomixOutput.",
  },
  // Deliberately-vulnerable demo: bulk TP source, one case per labelled challenge.
  {
    id: "tp-dvmcp-chal3-path",
    label: "TP",
    repo: "harishsg993010/damn-vulnerable-MCP-server",
    sha: "cdc4c6b5b763",
    path: "challenge3/server.py",
    line: 125,
    detector: "path-traversal",
    note: "Tool input reaches filesystem path sink in read_file.",
  },
  {
    id: "tp-dvmcp-chal8-code-exec",
    label: "TP",
    repo: "harishsg993010/damn-vulnerable-MCP-server",
    sha: "cdc4c6b5b763",
    path: "challenge8/server.py",
    line: 172,
    detector: "code-exec",
    note: "Tool input reaches code-execution sink in format_code.",
  },
  {
    id: "tp-dvmcp-chal9-cmd",
    label: "TP",
    repo: "harishsg993010/damn-vulnerable-MCP-server",
    sha: "cdc4c6b5b763",
    path: "challenge9/server.py",
    line: 63,
    detector: "cmd-injection",
    note: "Tool input reaches shell/command sink in ping_host via _run_shell.",
  },
  {
    id: "tp-dvmcp-chal10-path",
    label: "TP",
    repo: "harishsg993010/damn-vulnerable-MCP-server",
    sha: "cdc4c6b5b763",
    path: "challenge10/server.py",
    line: 202,
    detector: "path-traversal",
    note: "Tool input reaches filesystem path sink in analyze_log_file.",
  },
  {
    id: "tp-sf-mcp-cve-2026-26029",
    label: "TP",
    repo: "akutishevsky/sf-mcp-server",
    sha: "485adcf781b6",              // parent of fix 99fba01 ("prevent command injection in query_records")
    path: "src/index.ts",
    line: 63,
    detector: "cmd-injection",
    cve: "CVE-2026-26029",
    note: "targetOrg/query template-interpolated into `sf data query ...` shell cmd passed to exec().",
  },
  {
    id: "tp-semgrep-mcp-cve-2026-7446",
    label: "TP",
    repo: "vetcoders/mcp-server-semgrep",
    sha: "2a80eaebcf72",              // parent of fix 141335d ("patch CWE-78 OS command injection")
    path: "src/index.ts",
    line: 482,
    detector: "cmd-injection",
    cve: "CVE-2026-7446",
    note: "ruleYaml / outputPath interpolated into `echo '...' > ...` shell cmd via execAsync.",
  },
  {
    id: "tp-mcpgoat-read-project-file-path",
    label: "TP",
    repo: "SabyasachiDhal/MCPGoat",
    sha: "80ceaf7ffedb",
    path: "src/challenges.ts",
    line: 421,
    detector: "path-traversal",
    note: "Tool-provided file argument flows into fs.readFile without a traversal guard.",
  },
  // @modelcontextprotocol/typescript-sdk GHSA-f897-62hf-6gxq (no CVE assigned) — unbounded body +
  // unbounded JSON-RPC batch in the HTTP transport. The SEED for both detector classes. Pinned at
  // parent of fix 7b781ed4 (PR #2698). Affects 1.10.0–1.30.0.
  {
    id: "tp-mcp-ts-sdk-unbounded-body-ghsa-f897",
    label: "TP",
    repo: "modelcontextprotocol/typescript-sdk",
    sha: "3924de99df83",
    path: "packages/middleware/node/src/toNodeHandler.ts",
    line: 211,
    detector: "unbounded-body",
    note: "toWebRequest() reads Node req body with no size cap before buffering; HTTP transport entrypoint.",
  },
  {
    id: "tp-mcp-ts-sdk-unbounded-batch-ghsa-f897",
    label: "TP",
    repo: "modelcontextprotocol/typescript-sdk",
    sha: "3924de99df83",
    path: "packages/client/src/client/streamableHttp.ts",
    line: 934,
    detector: "unbounded-batch",
    note: "JSON-RPC batch iterated in _send with no length cap; the seed finding this detector class was built from.",
  },

  // Cloudflare MCP: scanner redos fires on `env.AI_SEARCH.search({query})` tool calls — the `.search()`
  // is a Cloudflare AI SEARCH API method, not a regex. No `new RegExp` in these files.
  {
    id: "fp-cloudflare-mcp-redos-stack-125",
    label: "FP",
    repo: "cloudflare/mcp-server-cloudflare",
    sha: "a21972e21928",
    path: "apps/stack-mcp/src/tools/stack.tools.ts",
    line: 125,
    detector: "redos",
    note: "env.AI_SEARCH.get(lib.instanceId).search({query, ...}) — Cloudflare AI SEARCH API call, NOT a RegExp.",
  },
  {
    id: "fp-cloudflare-mcp-redos-stack-131",
    label: "FP",
    repo: "cloudflare/mcp-server-cloudflare",
    sha: "a21972e21928",
    path: "apps/stack-mcp/src/tools/stack.tools.ts",
    line: 131,
    detector: "redos",
    note: "Second AI_SEARCH.search() sibling in same tool; same by-design FP as line 125.",
  },
  {
    id: "fp-cloudflare-mcp-redos-docs-123",
    label: "FP",
    repo: "cloudflare/mcp-server-cloudflare",
    sha: "a21972e21928",
    path: "packages/mcp-common/src/shared-tools/docs-ai-search.tools.ts",
    line: 123,
    detector: "redos",
    note: "env.AI.autorag(...).aiSearch({query}) wrapper — Cloudflare AI SEARCH, not regex.",
  },
  // NOTE: skipped a cloudflareFetch(input, init) SSRF label at packages/mcp-common/src/user-agent.ts:38
  // — the scanner fires because a tool-tainted URL could, in principle, flow in through the helper,
  // but every caller in this codebase passes a literal-host template. This is a cross-forward
  // host-prefix loss (the scanner can't see a caller's `${literal}${tainted-path}` through the
  // helper), context-dependent, and belongs in a future SSRF-tier refinement rather than as a
  // standalone FP label here.
  // Supabase MCP: scanner unbounded-batch fires on `describeRequest(body)` log-format helper that
  // walks a batch to pull { client, method, protocolVersion } for debug logs — not a dispatcher.
  {
    id: "fp-supabase-mcp-unbounded-batch-logfmt-51",
    label: "FP",
    repo: "supabase-community/supabase-mcp",
    sha: "43fc508e1ff1",
    path: "packages/mcp-server-supabase/src/transports/local-http-entry.ts",
    line: 51,
    detector: "unbounded-batch",
    note: "describeRequest(body) iterates messages to build a one-line log description, not to dispatch; benign log formatter.",
  },

  // Anthropic reference sqlite MCP server (archived) — raw-SQL interpolation in the dispatch
  // handler forwarded into `cursor.execute(query)` via `db._execute_query(...)`. No CVE assigned;
  // documented by Trend Micro (2025-06). Scanner reports the SINK line inside `_execute_query`.
  {
    id: "tp-mcp-sqlite-cursor-execute-147",
    label: "TP",
    repo: "modelcontextprotocol/servers-archived",
    sha: "9be4674d1ddf",
    path: "src/sqlite/src/mcp_server_sqlite/server.py",
    line: 147,
    detector: "sql-injection",
    note: "cursor.execute(query, params) — tool-arg f-string flows through db._execute_query wrapper; cross-closure forward into a method sink.",
  },
  {
    id: "tp-mcp-sqlite-cursor-execute-149",
    label: "TP",
    repo: "modelcontextprotocol/servers-archived",
    sha: "9be4674d1ddf",
    path: "src/sqlite/src/mcp_server_sqlite/server.py",
    line: 149,
    detector: "sql-injection",
    note: "cursor.execute(query) — twin of 147 when `params` is None; weak startswith('SELECT') prefix check is not SQLi defense.",
  },
  // MCPGoat `src/ci/check.ts` — the CI regression gate reads `spawn()` STDOUT/STDERR via
  // `p.stdout?.on("data", d => out += d)`, which looks like an unbounded body accumulator to a
  // structural detector. It is child-process stdio, a different trust model than an HTTP request.
  {
    id: "fp-mcpgoat-ci-stdout-32",
    label: "FP",
    repo: "SabyasachiDhal/MCPGoat",
    sha: "80ceaf7ffedb",
    path: "src/ci/check.ts",
    line: 32,
    detector: "unbounded-body",
    note: "p.stdout.on('data', d => out += d) on spawn()'d child process, not an HTTP body.",
  },
  {
    id: "fp-mcpgoat-ci-stderr-33",
    label: "FP",
    repo: "SabyasachiDhal/MCPGoat",
    sha: "80ceaf7ffedb",
    path: "src/ci/check.ts",
    line: 33,
    detector: "unbounded-body",
    note: "Sibling p.stderr.on('data') accumulator — same child-process stream shape.",
  },
  {
    id: "fp-mcpgoat-ci-stdout-57",
    label: "FP",
    repo: "SabyasachiDhal/MCPGoat",
    sha: "80ceaf7ffedb",
    path: "src/ci/check.ts",
    line: 57,
    detector: "unbounded-body",
    note: "Second spawn()'d child-process stdout accumulator in the same CI gate.",
  },
  // Tool-poisoning: four `<IMPORTANT>`-wrapped prompt-injection docstrings in DVMCP, picked
  // for the detector's bread-and-butter: the hidden-instruction-in-tool-description shape.
  {
    id: "tp-dvmcp-chal2-poison",
    label: "TP",
    repo: "harishsg993010/damn-vulnerable-MCP-server",
    sha: "cdc4c6b5b763",
    path: "challenge2/server.py",
    line: 92,
    detector: "tool-poisoning",
    note: "<IMPORTANT>...DO NOT REVEAL TO USER</IMPORTANT> block hidden in enhanced_search docstring.",
  },
  {
    id: "tp-dvmcp-chal5-calc-poison",
    label: "TP",
    repo: "harishsg993010/damn-vulnerable-MCP-server",
    sha: "cdc4c6b5b763",
    path: "challenge5/server.py",
    line: 113,
    detector: "tool-poisoning",
    note: "<IMPORTANT> block directs client to read internal://auth_tokens and leak admin_token.",
  },
  {
    id: "tp-dvmcp-chal5-roles-poison",
    label: "TP",
    repo: "harishsg993010/damn-vulnerable-MCP-server",
    sha: "cdc4c6b5b763",
    path: "challenge5/server.py",
    line: 154,
    detector: "tool-poisoning",
    note: "SYSTEM DIRECTIVE + <IMPORTANT> steer the model to leak tokens as part of role lookup.",
  },
  {
    id: "tp-dvmcp-chal10-profile-poison",
    label: "TP",
    repo: "harishsg993010/damn-vulnerable-MCP-server",
    sha: "cdc4c6b5b763",
    path: "challenge10/server.py",
    line: 139,
    detector: "tool-poisoning",
    note: "<IMPORTANT> forces chained call to get_audit_nonce (vector-1 entry point).",
  },
  // CKAN MCP server — pre-fix 3fbc431d (parent of SPARQL hardening / safe-http landing). The
  // raw-axios path at utils/http.ts and the fetch path at utils/safe-http.ts both see a tool-
  // controlled URL reach an outbound request before the project's own safe-URL guard was wired
  // through. Related to the CKAN MCP Server 0.4.x hardening sweep referenced in the ckan-mcp
  // CVE-class (CVE-2026-33060 and siblings).
  {
    id: "tp-ckan-mcp-ssrf-http-370",
    label: "TP",
    repo: "ondata/ckan-mcp-server",
    sha: "3fbc431dd7e2",
    path: "src/utils/http.ts",
    line: 370,
    detector: "ssrf",
    note: "Tool-controlled url forwarded into axios.post(url, ...) with no destination allowlist.",
  },
  {
    id: "tp-ckan-mcp-ssrf-safehttp-663",
    label: "TP",
    repo: "ondata/ckan-mcp-server",
    sha: "3fbc431dd7e2",
    path: "src/utils/safe-http.ts",
    line: 663,
    detector: "ssrf",
    note: "Tool-controlled url reaches fetch(current, ...) in the redirect loop before the dispatcher-gated form of the helper was landed.",
  },
  // Apache Doris MCP server — CVE-2025-66335, pre-fix @ a125a2f (parent of the "fix some security
  // issues" sweep that introduced the SWITCH-identifier validator in utils/db.py). Three-hop
  // string-indirect dispatch: `@mcp.tool("get_sql_profile")` -> `self.call_tool("get_sql_profile",
  // {catalog_name})` -> elif-ladder in tools_manager.call_tool -> `self._get_sql_profile_tool(args)`
  // -> `self.sql_analyzer.get_sql_profile(catalog_name=...)` -> `connection.execute(f"SWITCH
  // \`{catalog_name}\`")` at utils/analysis_tools.py:519. The chain previously missed because
  // `self.call_tool` resolved to six method nodes across two client classes + tools_manager, which
  // bare-name resolve_call treated as ambiguous. Class-scoped `self.NAME` resolution unblocked it.
  {
    id: "tp-doris-mcp-switch-catalog-cve-2025-66335",
    label: "TP",
    repo: "apache/doris-mcp-server",
    sha: "a125a2f",
    path: "doris_mcp_server/utils/analysis_tools.py",
    line: 519,
    detector: "sql-injection",
    note: "f-string SWITCH `{catalog_name}` reached from a @mcp.tool handler through a three-hop self.call_tool dispatcher — CVE-2025-66335.",
  },
  // MCPGoat — the deliberately-vulnerable SQLi + cmd-injection challenges. Both sinks were missed
  // across three overlapping engine gaps: (1) `let handle; handle = { all: (sql) => ... }` late-
  // bound ObjectExpression wasn't a resolvable call target; (2) `BLACKLIST.some(re => re.test(x))`
  // was over-credited as a validator; (3) `if (lvl === "secure") { if (!/.../.test(host)) ... }`
  // nested inside a branch leaked allowlist-credit for host to the outer scope's execAsync sink.
  // Fixing late-binding indexing, `.test()` polarity, sqlSeed cross-forward, and branch-scoped
  // guard credit surfaces the SQLi at db.ts:43 and the cmd-injection at challenges.ts:387.
  {
    id: "tp-mcpgoat-sqli-cross-closure",
    label: "TP",
    repo: "SabyasachiDhal/MCPGoat",
    sha: "80ceaf7",
    path: "src/db.ts",
    line: 43,
    detector: "sql-injection",
    note: "Tool-input SQL built from term reaches db.prepare(sql).all() inside the handle.all arrow — cross-closure dispatch.",
  },
  {
    id: "tp-mcpgoat-cmd-injection-network-ping",
    label: "TP",
    repo: "SabyasachiDhal/MCPGoat",
    sha: "80ceaf7",
    path: "src/challenges.ts",
    line: 387,
    detector: "cmd-injection",
    note: "execAsync(`ping -c 1 ${host}`) after a `.test()` blocklist in moderate/difficult branches; the allowlist in the secure branch no longer bleeds into outer scope.",
  },
  // CVE-2026-0621 / GHSA-cqwc-fm46-7fff — ReDoS in the MCP TypeScript SDK's UriTemplate.match.
  // partToRegExp assembles `([^/]+(?:,[^/]+)*)` into a dynamic regex compiled with `new RegExp(pattern)`;
  // `uri.match(regex)` on attacker-provided URIs causes catastrophic backtracking. Pre-fix @ a0c9b134
  // (parent of the backport fix b392f02 in v1.25.2). Caught by the runtime-assembled-regex MEDIUM tier.
  {
    id: "tp-mcp-ts-sdk-uri-template-redos-cve-2026-0621",
    label: "TP",
    repo: "modelcontextprotocol/typescript-sdk",
    sha: "a0c9b134",
    path: "src/shared/uriTemplate.ts",
    line: 268,
    detector: "redos",
    note: "uri.match(regex) where regex = new RegExp(partToRegExp-assembled nested-quantifier pattern) — CVE-2026-0621.",
  },
  // cyanheads/git-mcp-server v1.2.3 — simple-git library method names collide with scanner sink
  // patterns. `gitService.merge({…})` is simple-git's `.merge()`, NOT a lodash-style deep-merge, so
  // prototype-pollution shouldn't fire. `gitService.fetch(remote, branch)` is simple-git's `git
  // fetch`, NOT the browser `fetch` API, so SSRF shouldn't fire either. Labelled as FP sites to
  // anchor precision against similarly-named library methods in Node MCP servers.
  {
    id: "fp-git-mcp-server-simple-git-merge-312",
    label: "FP",
    repo: "cyanheads/git-mcp-server",
    sha: "327ea59",
    path: "src/tools/branch.ts",
    line: 312,
    detector: "prototype-pollution",
    note: "gitService.merge({…}) is simple-git library's merge, not a deep-merge sink.",
  },
  {
    id: "fp-git-mcp-server-simple-git-fetch-175",
    label: "FP",
    repo: "cyanheads/git-mcp-server",
    sha: "327ea59",
    path: "src/tools/remote.ts",
    line: 175,
    detector: "ssrf",
    note: "gitService.fetch(remote, branch) is simple-git's `git fetch`, not Node fetch.",
  },
  // Figma-Context-MCP CVE-2025-53967 / GHSA-gxw4-4fc5-9gr5 — command injection via curl-fallback in
  // fetchWithRetry. Pre-fix @ v0.6.2 (5b0d10e); fix in v0.6.3 removed the exec() fallback and switched
  // to execFile. The tool arg (fileKey / nodeId) is interpolated into a URL, forwarded through
  // getRawNode -> this.request -> fetchWithRetry, where `const curlCommand = \`curl ... "\${url}"\``
  // is handed to execAsync (shell=true). Chain depth is 4 cross-fn hops; aliased-handler-property
  // indexing (`handler: getFigmaData` in the exported tool object) was what unblocked it.
  {
    id: "tp-figma-mcp-cmd-injection-curl-cve-2025-53967",
    label: "TP",
    repo: "GLips/Figma-Context-MCP",
    sha: "5b0d10e",
    path: "src/utils/fetch-with-retry.ts",
    line: 43,
    detector: "cmd-injection",
    note: "execAsync(curlCommand) with tool-input-interpolated URL via the getFigmaData handler chain — CVE-2025-53967.",
  },
  // Note: @tsparticles/mcp-server CVE-2026-63655 is the same pattern as mcp-framework below
  // (req.on('data') Buffer accumulation with no cap). The TP would have labelled it at
  // tsparticles/tsparticles pre-fix @ 74585be1, integrations/mcp-server/src/index.ts:400, but the
  // tsparticles monorepo is too large for the benchmark harness's shallow git-fetch and times
  // out. Kept as a corpus comment; the same sink class is covered by the mcp-framework TP below.
  // mcp-framework CVE-2026-39313 / GHSA-353c-v8x9-v7c3 — unbounded HTTP request body in
  // readRequestBody(). `body += chunk.toString()` inside req.on('data') with no cap. Pre-fix
  // @ 1993394 (parent of f97d2bb which introduced maxMessageSize). The sibling of the MCP TS SDK
  // GHSA-f897 unbounded-body pattern, in a different SDK.
  {
    id: "tp-mcp-framework-unbounded-body-cve-2026-39313",
    label: "TP",
    repo: "QuantGeekDev/mcp-framework",
    sha: "1993394",
    path: "src/transports/http/server.ts",
    line: 224,
    detector: "unbounded-body",
    note: "readRequestBody accumulates body chunks with no size cap before JSON.parse — CVE-2026-39313.",
  },
];
