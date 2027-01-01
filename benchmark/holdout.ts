// Holdout corpus — cases added AFTER the current detectors stabilized and
// NEVER inspected during detector tuning (Round-3 ledger-review directive).
//
// Discipline:
//   1. Every case here must be a publicly disclosed CVE or GHSA whose public
//      advisory was published AFTER the last commit that changed the
//      corresponding detector in src/.
//   2. No author of the detector may inspect the case's labeled line/location
//      before the first run. Added by: a maintainer (or future collaborator)
//      who is not the detector's author, picking a fresh public CVE.
//   3. If a case flips a detector's score, the detector MAY be fixed, but
//      the fix MUST introduce NEW negative/positive fixtures in corpus.ts,
//      not change the holdout.
//   4. Holdout cases do NOT get added to corpus.ts after the fact.
//
// Known gaps to fill before this file is useful:
//   - code-exec: needs TN fixtures (safe exec() wrappers)
//   - tool-poisoning: needs TN fixtures (benign tool metadata)
//   - prototype-pollution: needs TP fixtures (a real published CVE)
//
// Status: EMPTY. Do not report holdout precision/recall until this has
// at least 5 TP + 5 TN cases from post-development CVEs.

import type { Case } from "./corpus.js";

export const HOLDOUT: Case[] = [];
