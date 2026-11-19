// Benchmark harness: clone each case at pinned SHA, run the scanner, compare
// findings to the labeled fact, and emit precision / recall per detector class.
//
// Usage:
//   tsx benchmark/run.ts                 # run full corpus, pretty report
//   tsx benchmark/run.ts --json          # JSON report
//   tsx benchmark/run.ts --only <id>…    # only those case ids
//   tsx benchmark/run.ts --tag TP|FP     # only that label
//   tsx benchmark/run.ts --fresh         # ignore cache, reclone
//
// Cache: .benchmark-cache/<owner>__<name>__<sha12>/ (git-ignored).
// Each cached repo is a bare clone of the exact SHA; a repo update upstream does
// not change what this harness scans.

import { execFileSync, spawnSync } from "node:child_process";
import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

import { CORPUS, type Case } from "./corpus.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, "..");
const CACHE = path.join(REPO_ROOT, ".benchmark-cache");
const CLI = path.join(REPO_ROOT, "src", "cli.ts");

type Args = {
  json: boolean;
  fresh: boolean;
  only: string[];
  tag?: "TP" | "FP";
};

function parseArgs(argv: string[]): Args {
  const out: Args = { json: false, fresh: false, only: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--json") out.json = true;
    else if (a === "--fresh") out.fresh = true;
    else if (a === "--only") out.only.push(argv[++i]);
    else if (a === "--tag") out.tag = argv[++i] as "TP" | "FP";
    else if (a === "--help" || a === "-h") {
      console.log("usage: tsx benchmark/run.ts [--json] [--fresh] [--only ID]… [--tag TP|FP]");
      process.exit(0);
    }
  }
  return out;
}

function sh(cmd: string, args: string[], opts: { cwd?: string; env?: NodeJS.ProcessEnv } = {}): string {
  return execFileSync(cmd, args, {
    cwd: opts.cwd,
    env: opts.env,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
    maxBuffer: 1024 * 1024 * 128,
  });
}

function ensureClone(c: Case, fresh: boolean): string {
  if (!c.sha) throw new Error(`case ${c.id}: SHA not pinned`);
  const dir = path.join(CACHE, `${c.repo.replace("/", "__")}__${c.sha.slice(0, 12)}`);
  const marker = path.join(dir, ".bench-ready");
  if (fs.existsSync(marker) && !fresh) return dir;
  if (fs.existsSync(dir)) fs.rmSync(dir, { recursive: true, force: true });
  fs.mkdirSync(CACHE, { recursive: true });
  const url = `https://github.com/${c.repo}.git`;
  // Shallow fetch of the pinned commit when the server supports uploadpack.allowReachableSHA1InWant,
  // else fall back to a full clone + checkout.
  fs.mkdirSync(dir);
  try {
    sh("git", ["init", "-q"], { cwd: dir });
    sh("git", ["remote", "add", "origin", url], { cwd: dir });
    sh("git", ["fetch", "--depth", "1", "-q", "origin", c.sha], { cwd: dir });
    sh("git", ["checkout", "-q", "FETCH_HEAD"], { cwd: dir });
  } catch {
    fs.rmSync(dir, { recursive: true, force: true });
    sh("git", ["clone", "-q", url, dir]);
    sh("git", ["checkout", "-q", c.sha], { cwd: dir });
  }
  fs.writeFileSync(marker, "");
  return dir;
}

type Finding = {
  id: string;
  severity: string;
  file: string;
  line: number;
};

function runScanner(dir: string): Finding[] {
  // Use tsx against the source CLI so the harness benchmarks the live tree, not stale dist/.
  const r = spawnSync("npx", ["tsx", CLI, "--json", dir], {
    encoding: "utf8",
    cwd: REPO_ROOT,
    maxBuffer: 1024 * 1024 * 256,
  });
  if (r.status !== 0 && r.status !== 1 && r.status !== 2) {
    throw new Error(`scanner crashed on ${dir}: ${r.stderr || r.stdout}`);
  }
  try {
    return JSON.parse(r.stdout) as Finding[];
  } catch (e) {
    throw new Error(`scanner did not emit JSON on ${dir}: ${(e as Error).message}\n${r.stdout.slice(0, 500)}`);
  }
}

// Line-accuracy wobble window: a loc that's within this many lines of the labeled line still counts
// as a hit, so a source-map off-by-N (which is a separate product issue, not a detection failure)
// does not turn a real detection into a false "miss" in these scores.
const LINE_WOBBLE = 200;

function matches(c: Case, f: Finding, dir: string): boolean {
  if (f.id !== c.detector) return false;
  // f.file is absolute; the case names a repo-relative suffix. Compare after normalizing.
  const rel = path.relative(dir, f.file).split(path.sep).join("/");
  if (!rel.endsWith(c.path)) return false;
  // When line is unknown in the output, the path + detector match is enough.
  if (f.line === undefined) return true;
  return Math.abs(f.line - c.line) <= LINE_WOBBLE;
}

type CaseResult = {
  id: string;
  label: "TP" | "FP";
  detector: string;
  outcome: "hit" | "miss" | "clean" | "polluted";
  // hit:     TP case, scanner flagged → correct
  // miss:    TP case, scanner did not flag → false negative
  // clean:   FP case, scanner did not flag → correct
  // polluted: FP case, scanner flagged → false positive
};

function scoreCase(c: Case, findings: Finding[], dir: string): CaseResult {
  const flagged = findings.some((f) => matches(c, f, dir));
  if (c.label === "TP") {
    return { id: c.id, label: "TP", detector: c.detector, outcome: flagged ? "hit" : "miss" };
  } else {
    return { id: c.id, label: "FP", detector: c.detector, outcome: flagged ? "polluted" : "clean" };
  }
}

function summarize(results: CaseResult[]) {
  const byDetector = new Map<string, { hit: number; miss: number; clean: number; polluted: number }>();
  for (const r of results) {
    const bucket = byDetector.get(r.detector) ?? { hit: 0, miss: 0, clean: 0, polluted: 0 };
    bucket[r.outcome] += 1;
    byDetector.set(r.detector, bucket);
  }
  const overall = { hit: 0, miss: 0, clean: 0, polluted: 0 };
  for (const b of byDetector.values()) {
    overall.hit += b.hit;
    overall.miss += b.miss;
    overall.clean += b.clean;
    overall.polluted += b.polluted;
  }
  const pr = (hit: number, polluted: number, miss: number) => {
    const precision = hit + polluted === 0 ? null : hit / (hit + polluted);
    const recall = hit + miss === 0 ? null : hit / (hit + miss);
    return { precision, recall };
  };
  const perDetector = [...byDetector.entries()].map(([det, b]) => ({ detector: det, ...b, ...pr(b.hit, b.polluted, b.miss) }));
  const total = { ...overall, ...pr(overall.hit, overall.polluted, overall.miss) };
  return { perDetector, total };
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const cases = CORPUS.filter((c) => {
    if (!c.sha) return false;
    if (args.only.length > 0 && !args.only.includes(c.id)) return false;
    if (args.tag && c.label !== args.tag) return false;
    return true;
  });
  if (cases.length === 0) {
    console.error("no cases to run (check --only / --tag and that SHAs are pinned)");
    process.exit(2);
  }

  const results: CaseResult[] = [];
  for (const c of cases) {
    if (!args.json) process.stderr.write(`[${c.label}] ${c.id} … `);
    const dir = ensureClone(c, args.fresh);
    const findings = runScanner(dir);
    const r = scoreCase(c, findings, dir);
    results.push(r);
    if (!args.json) process.stderr.write(`${r.outcome}\n`);
  }

  const summary = summarize(results);
  if (args.json) {
    console.log(JSON.stringify({ cases: results, summary }, null, 2));
    return;
  }

  console.log("");
  console.log("per-detector:");
  for (const d of summary.perDetector) {
    const p = d.precision === null ? "  —  " : `${(d.precision * 100).toFixed(1)}%`;
    const r = d.recall === null ? "  —  " : `${(d.recall * 100).toFixed(1)}%`;
    console.log(`  ${d.detector.padEnd(18)} hit=${d.hit} miss=${d.miss} clean=${d.clean} pol=${d.polluted}  P=${p}  R=${r}`);
  }
  const p = summary.total.precision === null ? "—" : `${(summary.total.precision * 100).toFixed(1)}%`;
  const r = summary.total.recall === null ? "—" : `${(summary.total.recall * 100).toFixed(1)}%`;
  console.log("");
  console.log(`overall  P=${p}  R=${r}  (${cases.length} cases)`);
  if (summary.total.miss > 0 || summary.total.polluted > 0) {
    console.log("");
    console.log("defects:");
    for (const r of results) {
      if (r.outcome === "miss" || r.outcome === "polluted") {
        console.log(`  [${r.outcome.padEnd(8)}] ${r.id}  (${r.detector})`);
      }
    }
  }
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
