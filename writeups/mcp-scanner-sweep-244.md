---
title: "I scanned 244 MCP servers for bugs and found none — here's why that was the win"
published: false
tags: security, mcp, staticanalysis, opensource
---

I built a static security scanner for MCP (Model Context Protocol) servers, pointed it at 244 of the most-installed third-party servers on GitHub, and it found **zero** novel vulnerabilities.

That sentence sounds like a failure. It was the most useful run I did all week — because the 1,200 findings it *did* produce taught me more about my own scanner than about MCP. This is the honest write-up: the sweep, the funnel, and the five false-positive classes I had to kill before the tool was worth trusting.

## The setup

MCP servers are the little programs that give an AI agent tools — "fetch this URL", "read this file", "run this query". There are ~40,000 of them with the `mcp-server` topic on GitHub alone, most written in the last year, most never security-reviewed. If you like finding bugs, that smells like an orchard nobody has picked.

The scanner (`kassi-mcp-scanner`, now [open-source, MIT](https://github.com/VadimToptunov/kassi-mcp-scanner)) is a static taint analyzer: it treats a tool's arguments as attacker-influenced (an LLM, or a malicious client, decides them) and flags when that input reaches a dangerous sink — `child_process`, `fs`, a raw SQL string, `fetch`, `unserialize`-style loaders, `new RegExp`, a deep merge — with no guard in between. It parses TypeScript/JavaScript (acorn) and Python (`ast`); it never runs the target.

## The sweep, and the funnel

I took the mid-tier band — 80 to 3,000 stars, enough users that a CVE would matter, not so famous that ten researchers already live there — deduped to 1,612 servers, and scanned the top 250 by stars. Here's the whole funnel, warts out:

```
250  repos selected
244  scanned OK          (6 were deleted/renamed/empty)
1209 raw findings (MEDIUM+)
 802 after dropping test files + obvious by-design
  89 repos with a surviving finding
  12 sharpest leads hand-audited (every SQLi, every cmd-inj, every file-write traversal)
   0 novel, reachable, unreported bugs
```

Zero. Every sharp lead evaporated on inspection: a false positive, a guard my scanner didn't recognize, or behavior that *is the point* of the tool. The one genuinely real command-injection I found (an ffmpeg wrapper building a shell string from tool input) turned out to be [already reported in its own issue tracker](https://github.com/sworddut/mcp-ffmpeg-helper/issues/6) months earlier. A couple of others were real but lived on one-star hobby repos where a CVE is worth roughly nothing.

Which brings us to the actual content of those 1,209 findings: mostly my scanner being confidently wrong.

## Five ways my scanner lied to me

### 1. It had been silently skipping every Python file

The worst kind of bug: the one that makes everything look fine. The compiled build resolved the Python helper script as `../py/mcpscan.py`, but `tsc` nests output under `dist/src/`, so from there `../py` pointed at a directory that didn't exist. No error — it just quietly analyzed zero Python, like a bouncer who can't read the guest list waving everyone through. Fixed by probing both path layouts. *Moral: a scanner that finds nothing and a scanner that scans nothing look identical from the outside. Test the floor, not just the ceiling.*

### 2. It flagged a regular expression as a shell command

```js
const command = `-i "${inputPath}" ${options} "${outputPath}"`;
```

Fine. But the scanner also lit up on things like `exec("ffmpeg", args)` where `exec` was a local bound to `execFile` — argv form, fixed program, no shell. A tainted *argument* to `execFile`/`spawn`/`fork` is inert: the args are passed as a vector, never parsed by a shell. Injection needs a tainted **program** (`args[0]`) or an explicit `shell: true`. My TS engine checked "any tainted argument"; the fix was to require the command/program position, exactly as the Python engine already did. That one change dropped the command-injection noise by more than half.

### 3. A constant got "tainted" by its own if-statement

```ts
const where = days === null ? "" : "WHERE created_at >= datetime('now', ?)";
db.query(`SELECT ... ${where}`, [days]);
```

The scanner flagged SQL injection. But `where` is *always* one of two string literals — the only user value, `days`, is bound as a parameter. The taint had leaked in through the ternary's **condition** (`days === null`), not its value. A `cond ? a : b` evaluates to a branch, never the condition, so taint must not flow from the test. Two lines to fix; it killed a whole class of "injection" in code that was already parameterized.

### 4. It didn't believe in guards it couldn't see inline

```python
self._require_valid_file_path(file_path)   # raises on ../, abs paths, escapes
full = os.path.join(base, file_path)
open(full)
```

Textbook-safe, and the scanner flagged it anyway, because the guard is a *named bouncer* that raises inside another function, and the sink uses a *derived* path (`full`), not the checked one. I taught it to recognize validator-bouncers (`validate_*`, `require_*`, `ensure_*`) and `Path.relative_to(base)`, and — the real fix — to make taint-clearing **transitive**: once an input is validated, anything derived only from it is clean too. Same idea on the JS side for named safe-resolvers.

### 5. Test fixtures were half the noise

Neither file walker skipped `test/` trees or `*.test.ts` / `test_*.py`. So deliberately-unsafe fixtures and functions literally commented *"not reachable through any MCP input — test seam only"* poured into the funnel. Skipping them was the single biggest cut. Obvious in hindsight; most good fixes are.

Every one of these got a regression test with a **positive control** — proof the fix didn't also blind the scanner to the real thing. That part isn't optional: it's very easy to "fix false positives" by quietly turning the detector off.

## What it actually taught me

**About MCP servers:** the two classes my scanner screams about most — SSRF and command execution — are usually *definitional*. An MCP server's whole job is often "fetch this URL" or "run this CLI". The scanner correctly sees tool-input → outbound-request → sink; that's the feature, not the bug. The payable version (a fetcher that forgets to block `169.254.169.254`, a converter that interpolates instead of passing argv) is a deeper per-server question a static pass can't answer alone. And the popular servers have mostly already closed their obvious holes, often with explicit anti-traversal guards.

**About static scanners:** false-positive precision *is* the product. A scanner that emits 1,209 findings you don't trust is worse than no scanner — it trains you to ignore it, and the one real bug drowns. The entire value of this sweep wasn't a CVE; it was turning a noisy tool into one whose HIGH findings I'd actually chase.

**About myself:** I went in assuming 40,000 under-audited servers meant easy bugs. The accessible, mid-tier surface is more picked-over than it looks, and the honest discipline is to **assume a finding is already known until you've proven otherwise** — I burned exactly one afternoon re-confirming a bug someone else had filed in June before I internalized that.

## Takeaways you can use

If you **write** MCP servers: pass user data to `execFile`/`spawn` as an argv array, never into a shell string; resolve file paths against a fixed root and reject escapes (and do it on the *derived* path you actually open); if you fetch URLs, block the private/loopback ranges and re-check after redirects; never build a `RegExp` or run `eval`/a deep-merge on raw tool input.

If you **write** scanners: skip tests, model argv-vs-shell, don't let taint flow through a ternary's condition, recognize bouncer guards transitively — and for every false-positive fix, write the positive control that proves you didn't just mute the detector.

The scanner is [here](https://github.com/VadimToptunov/kassi-mcp-scanner), MIT. It will tell you, honestly, when it finds nothing.
