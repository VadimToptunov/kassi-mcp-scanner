# kassi-mcp-scanner — labeled benchmark

Measures precision and recall on a hand-labeled corpus of real MCP-server repositories.

## Design

Each case in `corpus.ts` names one labeled fact:

- **TP**: at `<repo>@<sha>:<path>:<line>`, detector `<id>` **must** fire.
- **FP**: at `<repo>@<sha>:<path>:<line>`, detector `<id>` **must not** fire.

The rest of each repo is unlabeled and does not affect scoring. This keeps labels
focused and keeps precision/recall well-defined over the labeled subset:

```
precision = hit / (hit + polluted)        # polluted = FP case that fired
recall    = hit / (hit + miss)            # miss    = TP case that didn't fire
```

## Corpus provenance

- **FP side** — 12 hand-audited dead ends from the batch-1 sweep
  (`sweep-findings/batch1-results.md`, 2026-11-03). Each case names a surviving
  MEDIUM+ finding on a real mid-tier MCP repo that turned out, under manual
  inspection, to be a hardened guard / by-design behavior / regex-vs-exec
  confusion / array-argv spawn.

- **TP side** — publicly disclosed MCP CVEs cloned at the pre-fix commit, plus
  cases drawn from the deliberately-vulnerable demo servers (DVMCP, MCPGoat).
  Added by filling in the `tp-` stubs in `corpus.ts` with the parent of each
  fix commit.

## Running

```bash
# first run clones all cases into .benchmark-cache/ (git-ignored), then scans.
tsx benchmark/run.ts

# JSON for consumption by scripts / per-release diffs
tsx benchmark/run.ts --json

# single case
tsx benchmark/run.ts --only fp-elevenlabs-path-438

# one label only
tsx benchmark/run.ts --tag FP

# force re-clone (e.g. after you repin a SHA)
tsx benchmark/run.ts --fresh
```

The scanner is invoked as `tsx src/cli.ts --json <dir>`, so the measurement
reflects the current working tree — not stale `dist/`.

## Adding a case

Append a `Case` entry to `CORPUS` in `benchmark/corpus.ts`. Each case needs a
stable `id`, a `repo`, a pinned `sha` (short or full; cloned by exact commit),
a repo-relative `path` (suffix-matched against the scanner's absolute path),
a 1-indexed `line`, and the `detector` id as it appears in the scanner's JSON
output (`sql-injection`, `cmd-injection`, `path-traversal`, `ssrf`,
`unbounded-body`, `unbounded-batch`, `secret-exposure`, `tool-poisoning`,
`code-exec`). Add a short `note` explaining why the fact holds.

For TP cases, pick the commit **before** the fix landed. A later commit that
has silently fixed the primitive turns a TP case into a FN against a now-clean
file, which is not what we want to measure.

## Not covered

- **FN against unlabeled sinks in a TP repo.** A vulnerable repo frequently
  has more than one bug; this harness only scores the one named in the case.
  To measure recall across a whole vulnerable repo, add one case per bug.
- **Severity ranking quality.** The harness scores presence/absence, not
  severity. Severity-rank regressions need a separate oracle.
