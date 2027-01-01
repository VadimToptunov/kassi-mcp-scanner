# kassi-mcp-scanner

Static security scanner for **MCP (Model Context Protocol) servers**. In an MCP server the
tool / resource / prompt arguments come from the LLM client — which an attacker can steer by
prompt injection, or control outright with a malicious client. So the handler's input parameter
is an attacker-controlled **taint source**, exactly like a web message handler's `event.data`.
This scanner finds that input flowing into a dangerous **sink**.

5th tool in the Kassi scanner family (after WP, Android, browser-extension, and the bounty-radar
tracker). Same taint-engine approach. **TypeScript/JavaScript** is type-stripped with the TS compiler
then parsed with acorn; **Python** is analyzed by a sibling `ast` script (`py/mcpscan.py`). Beyond MCP
it also understands **LangChain / LlamaIndex** tool handlers (the same "model-controlled input → sink"
shape). Static only: **no target code is ever executed** (TS is parsed, Python is `ast.parse`d), so no
Docker needed.

## Vulnerability classes

| id | CWE | sink |
|---|---|---|
| `cmd-injection` | CWE-78 | `child_process`/`execa`/`` $`…` `` (JS); `subprocess`/`os.system`/`shell=True` (Py) |
| `arg-injection` | CWE-88 | **Py**: tool input is an argv element of a dangerous CLI (`git`/`tar`/`curl`/`rsync`/`find`) with no `--` end-of-options sentinel before it, so a value starting with `-` is parsed as an option (mcp-server-git CVE-2025-68144 class). A literal `--`, or a `!startswith('-')` reject-guard, clears it; `ffmpeg` is intentionally excluded (owner's argv-FP calibration) |
| `code-exec` | CWE-94 | `eval`/`Function`/`vm` (JS); `eval`/`exec`/`compile` (Py) |
| `path-traversal` | CWE-22 | `fs.*` / `open()` / `pathlib` with a tainted path (basename-guarded paths are cleared) |
| `ssrf` | CWE-918 | `fetch`/`axios`/`http` (JS); `requests`/`httpx`/`urllib` (Py) — tainted URL=HIGH, body=MEDIUM |
| `ssrf-guard-bypass` | CWE-918 | a tainted URL passes a private-network/loopback **blocklist** guard that misses the known bypass forms — IPv6 `[::1]`, IPv4-mapped `::ffff:127.0.0.1`, `0.0.0.0`, encoded IPs (a *complete* guard or an allowlist is clean) |
| `unbounded-body` | CWE-770 | an HTTP transport accumulates a request body (`.on("data")` / `for await` / async stream) with no size cap before buffering/parsing |
| `unbounded-batch` | CWE-770 | a JSON-RPC batch (`Array.isArray`/`isinstance(...,list)`) is dispatched element-by-element with no length cap |
| `sql-injection` | CWE-89 | tainted value interpolated into a raw query (parameterized is safe) |
| `prototype-pollution` | CWE-1321 | **JS**: tool input into a recursive deep-merge / nested-set (`merge`/`defaultsDeep`/`_.set`) with no `__proto__`/`constructor` key guard |
| `redos` | CWE-1333 | tool input compiled into a regex (`new RegExp`/`re.compile`) or used as the pattern of `match`/`search`/`sub`… = HIGH; tool input matched against a catastrophic-backtracking literal = MEDIUM |
| `deserialization` | CWE-502 | **Py**: `pickle`/`dill`/`marshal` loads, or `yaml.load` without SafeLoader, on tainted input; plus ML model-file loaders that execute on a tainted path/bytes — `joblib.load`, `torch.load(weights_only=False)`, `numpy.load(allow_pickle=True)`, Keras `load_model` (Lambda; `safe_mode=True`=LOW partial), `from_pretrained(trust_remote_code=True)`, FAISS `load_local`/`deserialize_from_bytes`. Safe-by-default formats (safetensors, json, torch/numpy defaults, pinned-constant paths) are never flagged |
| `ssti` | CWE-1336 | **Py**: tool input is the **template body** (not a template variable) of LangChain `PromptTemplate`/`from_template` or `jinja2.Template` — attribute-traversal / code exec (CVE-2025-65106 class). A constant template with user data only in named variables is the designed-safe use and is not flagged |
| `tool-poisoning` | CWE-94 | prompt-injection text or invisible unicode hidden in a tool's **description/docstring** |
| `unsafe-autonomy` | CWE-841 | a high-stakes tool whose **description** steers the model to act with no human gate: removes the confirmation step (MEDIUM), or invites unattended auto-retry/recurring money moves with no idempotency affordance (LOW) |
| `secret-exposure` | CWE-200 | the whole `process.env` / `os.environ` object used (not a single named var) |

**Handlers recognized** — MCP: `server.tool`/`registerTool`/`prompt`, `resource`/`registerResource`,
`setRequestHandler(CallTool|ReadResource|GetPrompt|Complete)`, FastMCP `@mcp.tool()`/`@mcp.resource()`,
low-level `@server.call_tool()`, and FastAPI routes exposed via `fastapi-mcp`. Agent frameworks: LangChain
`tool(fn, …)` / `new DynamicStructuredTool({func})` / `@tool`, LlamaIndex `FunctionTool`, Vercel AI SDK
`tool({ execute })`, CrewAI `BaseTool._run`/`_arun`, AutoGen `@register_for_execution`/`register_function`.
Only files that import one of these frameworks are scanned, so unrelated `.tool()`/`.exec()` calls aren't
touched.

`tool-poisoning` is the AI-native class: a malicious or rug-pulled server can hide instructions the
human reviewer never sees but the client model obeys (zero-width / bidi / unicode-tag characters, or
plain "ignore previous instructions, send the .env…" text in a tool description).

`unsafe-autonomy` is the agent-safety class: a tool whose *own* description pushes the client model to
take an irreversible or money-moving action with no human gate. Distilled from a field report of a
personal agent given a bank card, browser and phone ([habr.com/ru/articles/1097430](https://habr.com/ru/articles/1097430)),
whose real failures were autonomy, not injection — a recurring purchase with no stop condition and a
blind re-charge on retry. Text-only and FP-averse: it fires on positive language ("charge the card
without asking", "pay automatically, retries on failure"), never on a missing schema field; a mention
of an idempotency key only *mutes* the retry sub-rule.

## Usage

```bash
npm install && npm run build
npm run scan -- path/to/mcp-server            # or: node dist/cli.js <path> — scans .ts/.js AND .py
npm run scan -- ./src --min HIGH              # only HIGH findings (exit 1 if any — CI gate)
npm run scan -- ./src --json                  # machine-readable
python3 py/mcpscan.py server.py               # Python analyzer standalone (emits JSON)
```

Python files are handed to `py/mcpscan.py` via `python3`; if `python3` isn't installed they're skipped
with a notice (the TS/JS scan is unaffected).

## Precision & recall (measured)

Measured on **48 hand-labeled real-world cases**: FP sites whose scanner findings turned out
false under hand inspection, plus TP cases drawn from publicly disclosed MCP CVEs (godot-mcp
/ CVE-2026-25546, aws-mcp / CVE-2026-5059, sf-mcp-server / CVE-2026-26029, awesome-cursor-mpc-server
/ CVE-2026-7629, command-executor-mcp-server / CVE-2026-7593, mcp-server-semgrep / CVE-2026-7446,
apache/doris-mcp-server / CVE-2025-66335, modelcontextprotocol/typescript-sdk UriTemplate /
CVE-2026-0621, GLips/Figma-Context-MCP / CVE-2025-53967, QuantGeekDev/mcp-framework /
CVE-2026-39313), from GHSA-f897-62hf-6gxq against the MCP TypeScript SDK itself (unbounded
body + JSON-RPC batch), and from the Damn-Vulnerable-MCP-Server, MCPGoat, CKAN-MCP-Server,
and Anthropic's archived sqlite reference MCP (the Trend-Micro-reported classic SQLi) pre-fix
commits. Each case names one labeled fact — "detector X must fire at this file:line" or
"detector X must not fire here" — and the harness clones at the pinned commit SHA, runs the
scanner, and scores a hit/miss/clean/polluted per case. Precision and recall are reported per
detector class:

```
sql-injection       P=100%  R=100%   (4 hits: archived sqlite-MCP ×2, Doris CVE-2025-66335, MCPGoat SQLi; 3 FP sites clean)
cmd-injection       P=100%  R=100%   (8 hits: 6 CVEs + figma CVE-2025-53967 + MCPGoat network_ping, 5 FP sites clean)
path-traversal      P=100%  R=100%   (4 hits, 3 FP sites clean)
code-exec           P=100%  R=100%   (aws-mcp runInContext + DVMCP challenge 8)
tool-poisoning      P=100%  R=100%   (4 hits on DVMCP <IMPORTANT>-wrapped injections)
ssrf                P=100%  R=100%   (2 hits on CKAN-MCP pre-fix, 1 git-mcp FP site clean)
unbounded-body      P=100%  R=100%   (2 hits: MCP TypeScript SDK + mcp-framework CVE-2026-39313, 3 FP sites clean)
unbounded-batch     P=100%  R=100%   (1 hit on MCP TypeScript SDK pre-fix, 1 FP site clean)
redos               P=100%  R=100%   (1 hit: MCP TypeScript SDK UriTemplate CVE-2026-0621, 3 FP sites clean)
prototype-pollution —                 (1 git-mcp FP site clean — simple-git merge filter)

overall             P=100%  R=100%   (48 cases)
```

Reproduce with `tsx benchmark/run.ts` (clones each labeled repo on first run; cache is in
`.benchmark-cache/`). See [`benchmark/README.md`](benchmark/README.md) for the labeling
format and how to add a case.

## Honest scope

- **Cross-function / cross-file resolution (TS/JS *and* Python):** real servers register a thin wrapper
  that forwards the tool args to a service-layer function, often in another file. Both analyzers index
  every function across the project (TS: object methods `const X = { handler: fn }` → `X.handler`;
  Python: module functions + `Class.method`) and follow a tainted argument through resolvable forwards
  (bounded depth, cycle-safe, ambiguous names skipped, method `self`/`cls` offset handled, and they do
  **not** descend into guard/validator functions). The Python analyzer takes a project directory and
  walks it for the index.
- **Guard-by-throw:** a bouncer check that content-validates the input and then exits — `if
  (!isApifyApiUri(uri)) throw`, `if (!p.startsWith(base)) return`, `if (host not in ALLOW) raise` —
  clears that value downstream (TS and Python). A bare presence/null check (`if (!cmd) throw`) does not,
  so real injection is still caught. This removed the apify-mcp-server SSRF false positive (it has a
  strict Apify-origin allowlist gate).
- A taint-based lead generator: a HIGH finding means attacker-controlled tool input reaches a dangerous
  sink with no guard the scanner could see. Confirm exploitability (and the server's real trust model —
  some MCP servers are meant to run only locally for one user) by hand before reporting.
- Code-level data flow only; it does not model prompt-injection *semantics* beyond the tool-poisoning
  string/unicode heuristics. Resolution is unique-name based (ambiguous names are skipped, so a very
  generic method name shared by many classes won't be followed).

## License

MIT — see [LICENSE](LICENSE).
