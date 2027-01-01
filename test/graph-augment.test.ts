// Integration test — invokes kassi-graph against the MCP vulnerable fixture
// bundled with kassi-graph (relative path lookup). Skipped if kassi-graph is
// not installed locally.

import { test } from 'node:test';
import assert from 'node:assert';
import { existsSync } from 'node:fs';
import { runGraphAugment } from '../src/graph-augment.js';

const FIXTURE_PATH =
  '/Users/vadimtoptunov/IdeaProjects/kassi-graph/examples/corpus/mcp_vulnerable';
const KASSI_GRAPH =
  '/Users/vadimtoptunov/IdeaProjects/kassi-graph/.venv/bin/kassi-graph';

test('kassi-graph: MCP fixture surfaces inline-handler findings', { skip: !existsSync(FIXTURE_PATH) || !existsSync(KASSI_GRAPH) }, async () => {
  const result = await runGraphAugment({
    binary: KASSI_GRAPH,
    adapter: 'mcp',
    target: FIXTURE_PATH,
  });
  assert.ok(result.findings.length >= 2, `expected >= 2 findings, got ${result.findings.length}`);
  const sinkNames = new Set(result.findings.map((f) => f.sink.name.split('.').pop()));
  assert.ok(sinkNames.has('execSync') || sinkNames.has('readFile'),
    `expected sinks execSync or readFile, got ${JSON.stringify([...sinkNames])}`);
});
