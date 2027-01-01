// kassi-graph integration — subprocess call to produce reachability findings
// that complement acorn-walk taint output.
//
// Why both? acorn-walk taint catches tainted-arg-to-sink flows that follow
// JS dataflow. kassi-graph catches "handler reaches sink without passing
// sanitizer" at the call-graph level — different question, different noise
// profile. Combining them improves coverage.

import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

const execFileP = promisify(execFile);

export interface GraphFinding {
  source: { name: string; location: string | null; description: string };
  sink: { name: string; location: string | null; description: string };
  path: { name: string; callsite?: string | null }[];
  confidence: 'high' | 'medium' | 'low';
  severity_hint: 'high' | 'medium' | 'low';
  why: string;
}

export interface GraphResult {
  target: string;
  adapter: string;
  stats: Record<string, number>;
  findings: GraphFinding[];
}

export interface GraphAugmentOptions {
  /** Path to the kassi-graph CLI entrypoint. Defaults to looking on PATH. */
  binary?: string;
  /** Adapter name; "mcp" is the natural choice for MCP servers. */
  adapter?: string;
  /** Target directory to scan. */
  target: string;
  /** Substrings to exclude from both source and sink locations. */
  exclude?: string[];
  /** Max BFS depth; default 8 upstream. */
  maxDepth?: number;
  /** Timeout in milliseconds. */
  timeoutMs?: number;
}

/**
 * Run kassi-graph as a subprocess and return its parsed JSON output.
 *
 * Example:
 *   const result = await runGraphAugment({ target: './my-mcp-server' });
 *   for (const f of result.findings) {
 *     console.log(f.severity_hint, f.source.name, '→', f.sink.name, '@', f.sink.location);
 *   }
 */
export async function runGraphAugment(
  opts: GraphAugmentOptions,
): Promise<GraphResult> {
  const binary = opts.binary ?? 'kassi-graph';
  const adapter = opts.adapter ?? 'mcp';
  const args = ['query', '--adapter', adapter, '--target', opts.target, '--json'];
  if (opts.maxDepth !== undefined) {
    args.push('--max-depth', String(opts.maxDepth));
  }
  for (const ex of opts.exclude ?? []) {
    args.push('--exclude', ex);
  }

  let stdout: string;
  try {
    const result = await execFileP(binary, args, {
      timeout: opts.timeoutMs ?? 60_000,
      maxBuffer: 32 * 1024 * 1024,
    });
    stdout = result.stdout;
  } catch (err: any) {
    const msg = err?.stderr?.toString?.() ?? err?.message ?? String(err);
    throw new Error(`kassi-graph failed: ${msg}`);
  }

  try {
    return JSON.parse(stdout) as GraphResult;
  } catch (err: any) {
    throw new Error(`kassi-graph JSON parse failed: ${err?.message ?? err}`);
  }
}

/**
 * Convenience: return findings merged with provided taint findings, ranked
 * by severity then confidence. Caller supplies the taint findings in the
 * same severity/confidence vocabulary; a simple ad-hoc merger.
 */
export function mergeFindings<T extends { severity_hint: string; confidence: string }>(
  taint: T[],
  graph: GraphFinding[],
): (T | GraphFinding)[] {
  const sevOrder = { high: 0, medium: 1, low: 2 } as Record<string, number>;
  const confOrder = { high: 0, medium: 1, low: 2 } as Record<string, number>;
  const merged: (T | GraphFinding)[] = [...taint, ...graph];
  merged.sort((a, b) => {
    const sa = sevOrder[a.severity_hint] ?? 2;
    const sb = sevOrder[b.severity_hint] ?? 2;
    if (sa !== sb) return sa - sb;
    const ca = confOrder[a.confidence] ?? 2;
    const cb = confOrder[b.confidence] ?? 2;
    return ca - cb;
  });
  return merged;
}
