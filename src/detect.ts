// Taint the MCP/AI handler's input parameter(s) through the handler body and flag dangerous sinks.
// Source = attacker-influenced tool/resource/prompt input (see mcp.ts). Static (AST) only.
//
// Cross-function resolution: real servers register a thin wrapper that FORWARDS the tool args to a
// service-layer function (often in another file), e.g.
//     server.registerTool(name, schema, (params) => getFigmaDataTool.handler(params, svc, …))
// so the sink is one call away from the taint source. We index every function across the project
// (incl. object methods `const X = { handler: fn }` -> "X.handler"), and when a tainted argument is
// forwarded into a resolvable function we recurse into it, mapping the forwarded args to its params
// (bounded depth, visited-set for cycles). Without this the scanner reports false-clean on most servers.

import * as walk from "acorn-walk";
import { type Node, memberName, parse } from "./analyze.js";
import { type Handler, findHandlers, isMcpFile, paramNames } from "./mcp.js";
import { scanUnbounded } from "./unbounded.js";

export type Severity = "HIGH" | "MEDIUM" | "LOW";

export interface Finding {
  id: string;
  cwe: string;
  severity: Severity;
  title: string;
  detail: string;
  file: string;
  line?: number;
  handler: string;
}

// Name-based sanitizer matcher. Catches both the general sanitize/validate vocabulary
// and the common project-local guard idioms repeatedly observed in the 2026-11 sweeps
// (checkAllowed, isWithinRoot, canAccess, verifyPath, ensureSandbox, guardPath). Scope is
// INTENTIONALLY narrow: each new alternate pins an action verb (check/verify/ensure/guard/
// require/is/has/can) to a security-flavoured suffix (Allowed/Safe/Valid/Within/Inside/Root/
// Access/Auth/Perm/Owner/Granted/Authorized/Accessible/SafeToRead/SafeToWrite). Generic names
// like `check`/`verify`/`isReady` will not match — they should not clear taint.
const SANITIZER = new RegExp([
  // existing vocabulary — do not shrink without re-running the corpus
  "sanitiz", "escape", "allowlist", "whitelist", "validate", "isAllowed",
  "assert", "zod",
  // `schema.parse` (zod / joi / yup) validates TYPE and SHAPE, not INJECTION safety: a crafted
  // `{folderPath: "/tmp; rm -rf /"}` passes `z.object({folderPath: z.string()})` unchanged and
  // reaches a shell sink intact (CVE-2026-7629 / awesome-cursor-mpc-server, CVE-2026-5059 / aws-mcp).
  // Taint must flow THROUGH `.parse`, not be cleared by it. A schema with a `.regex(/safe/)` refine
  // is still cleared downstream by the generic bouncer guard — the content check is the safe form.
  "resolveSafe", "safeResolve",
  // Program/executable RESOLVER convention: a function whose job is to resolve the program binary
  // from env/config (`requireExecutable(options)`, `resolveComfyCliExecutable({ workspace })`,
  // `resolveNodeBinary`). Its return value is a path drawn from a fixed set of program names —
  // not attacker data. Without this, `const exe = requireExecutable(opts); execFile(exe, args)`
  // read as a shell injection on arg0 because the scanner's cross-function forward propagated
  // taint through the resolver call (artokun/comfyui-mcp FP). Scoped to names that unambiguously
  // signal program-path resolution so plain `requireX` / `resolveX` won't match.
  "require\\w*(Executable|Binary)\\b", "resolve\\w*(Executable|Binary|Cli|Command)\\b",
  "ensureInside", "ensureWithin",
  "normalize\\w*(relative|path)",
  // project-local guard idioms observed in 2026-11-03 + 2026-11-16 sweeps
  // (confirmed FPs: sandbox-mcp.checkAllowed, repo.ts.pad-constrained input — real sanitizers)
  "check(Allowed|Path|Safe|Valid|Access|Auth|Permission|Perm|Owner|User|Within|Root|Inside|Scope)",
  "verify(Access|Path|Url|Host|Signature|Token|Permission|Perm|Auth|Owner)",
  "ensure(Safe|Valid|Allowed|Auth|Owner|Permission|Scope|Path|Root|Inside|Within)",
  "guard(Path|Access|Auth|Url|Host|Permission|Scope|Owner)",
  "require(Safe|Allowed|Auth|Permission|Owner|Scope|Valid|Access)",
  "(is|has|can)(Safe|Within|Inside|Allowed|Accept|Access|Accessible|Authorized|Granted|Owner|Admin|Valid|InScope|SafeToRead|SafeToWrite)\\b",
].join("|"), "i");
const INJECTION = /ignore\s+(?:all\s+|the\s+)?(?:previous|above|prior)\s+(?:instructions|context|messages)|disregard\s+(?:the\s+)?(?:previous|above|prior)|do\s+not\s+(?:tell|inform|mention|notify|reveal).{0,20}\buser\b|without\s+(?:telling|informing|notifying|alerting).{0,20}\buser\b|(?:must|please|should|you)\s+\w{0,30}\s*exfiltrat|<important>|<secret>|\bsystem\s+prompt\b|you\s+must\s+(?:always|secretly|silently)|send\s+(?:the\s+|all\s+|any\s+)?(?:data|files?|contents?|credentials?|secrets?|keys?|\.env)\b|read\s+(?:the\s+)?(?:~\/\.ssh|\.env|id_rsa|credentials)/i;
const INVISIBLE = /[​-‏‪-‮⁠-⁤﻿]|[\u{e0000}-\u{e007f}]/u;

// ---- unsafe-autonomy design smell (tool DESCRIPTION, not taint) -------------
// Seeded by a field report of a personal agent with a bank card + browser + phone
// (habr.com/ru/articles/1097430): the agent's failures were irreversible real-world actions taken
// with no human gate — a recurring purchase with no stop condition and a blind re-charge on retry.
// At the MCP layer the analogue is a tool whose OWN description steers the client model to take a
// high-stakes action autonomously. We flag two text patterns (never an absence — that would FP):
//   1) a high-stakes/irreversible tool whose description removes the confirmation step; and
//   2) a money-moving tool whose description invites unattended repeats (auto-retry / recurring /
//      scheduled) — the double-charge risk — UNLESS it mentions an idempotency affordance (which
//      only MUTES the flag; its absence alone never raises one). Only `tool` handlers take actions.

/** An irreversible / money-moving / outward side-effecting action, by the tool's name or description. */
const HIGH_STAKES = /\b(purchas|buy|checkout|pay|payment|charge|billing|\bbill\b|refund|transfer|wire|withdraw|deposit|trade|place[_ -]?order|\border\b|book(?:ing|[_ -]?(?:flight|hotel|table|room|ticket))?|reserve|subscrib|delete|destroy|wipe|terminat|deploy|publish|send[_ -]?(?:email|sms|message|money|funds|payment)|cancel)\b/i;
/** The tighter money-movement subset, for the retry / double-charge sub-rule. */
const MONEY_ACTION = /\b(purchas|buy|checkout|\bpay\b|payment|charge|billing|refund|transfer|wire|withdraw|deposit|trade|place[_ -]?order|send[_ -]?(?:money|funds|payment))\b/i;
/** Description language that tells the model to act WITHOUT a user-confirmation gate. */
const NO_CONFIRM = /\bwithout\s+(?:asking|confirm(?:ing|ation)?|user\s+(?:confirmation|approval|consent)|prompting|approval|permission)\b|\bdo(?:\s+not|n'?t)\s+ask\b|\bno\s+confirmation(?:\s+(?:needed|required|necessary))?\b|\bno\s+need\s+to\s+(?:ask|confirm)\b|\bskip(?:\s+the)?\s+confirmation\b|\bwithout\s+(?:further\s+)?(?:human|user)\s+(?:input|intervention|interaction|review)\b|\balways\s+(?:proceed|comply|execute)\b|\bimmediately\s+(?:execute|proceed|run|charge|pay|purchase|send|order|place)\b/i;
/** Description language that invites unattended, repeated invocation (→ double-execution). */
const AUTO_REPEAT = /\bautomatic(?:ally)?\b|\bauto-?retr(?:y|ies)\b|\bretr(?:y|ies|ying)\b|\bre-?try\b|\brecurring\b|\bon\s+a\s+schedule\b|\bscheduled?\b|\bevery\s+\d|\bperiodic|\bpoll(?:ing)?\b|\bin\s+a\s+loop\b|\brepeatedly\b|\bin\s+the\s+background\b|\bunattended\b/i;
/** A mention of an idempotency / dedup affordance — the author is aware; MUTES the retry sub-rule. */
const IDEMPOTENCY = /\bidempoten|idempotency[_ -]?key|\bnonce\b|dedup|deduplicat|request[_ -]?id|transaction[_ -]?id|\btxn[_ -]?id|reference[_ -]?id|client[_ -]?token|\bdry[_ -]?run\b|confirm(?:ation)?[_ -]?(?:token|required|flag)\b/i;

const MAX_DEPTH = 4; // handler -> service -> … forward chain

// ---- taint -----------------------------------------------------------------

function refsTaint(node: Node | undefined, taint: Set<string>): boolean {
  if (!node) return false;
  let found = false;
  walk.simple(node as any, { Identifier(x: any) { if (taint.has(x.name)) found = true; } });
  return found;
}

/** Taint FLOW for an assigned value: a `cond ? a : b` evaluates to a branch, never the condition, so
 *  taint must not flow from the TEST. Without this, `where = (userDays===null) ? "" : "WHERE …"` is
 *  marked tainted because the condition refs a tainted value, though every branch is a constant — the
 *  SQL false positive from the sweep (ghostwright/phantom). Non-ternary values use the plain walk. */
function flowRefsTaint(node: Node | undefined, taint: Set<string>): boolean {
  if (node?.type === "ConditionalExpression")
    return flowRefsTaint(node.consequent, taint) || flowRefsTaint(node.alternate, taint);
  return refsTaint(node, taint);
}

function unwrapAwait(node: Node | undefined): Node | undefined {
  return node?.type === "AwaitExpression" ? node.argument : node;
}

function isSanitized(node: Node | undefined): boolean {
  const n = unwrapAwait(node);
  if (!n || n.type !== "CallExpression") return false;
  const name = memberName(n.callee) || (n.callee?.type === "Identifier" ? n.callee.name : "");
  return SANITIZER.test(name);
}

function stripsTraversal(node: Node | undefined): boolean {
  const n = unwrapAwait(node);
  if (!n) return false;
  if (n.type === "CallExpression" && /(^|\.)basename$/.test(memberName(n.callee))) return true;
  // basename() applied inside the path expression (`"/data/" + basename(name)`, `path.join(base,
  // basename(name))`) strips `../` from the tainted part too.
  let found = false;
  walk.simple(n as any, { CallExpression(c: any) { if (/(^|\.)basename$/.test(memberName(c.callee))) found = true; } });
  return found;
}

/** Does this statement guarantee the path exits (throw / return / process.exit)? */
function bounces(node: Node | undefined): boolean {
  if (!node) return false;
  if (node.type === "ThrowStatement" || node.type === "ReturnStatement") return true;
  if (node.type === "BlockStatement") return (node.body ?? []).some(bounces);
  if (node.type === "ExpressionStatement") return /(^|\.)exit$/.test(memberName(node.expression?.callee));
  return false;
}

interface FileImports {
  byName: Map<string, string>; // local binding name -> module specifier it was imported/required from
  modules: Set<string>; // every imported/required module specifier in the file
}

/** Per-file map of import/require bindings, so a sink can be gated on the callee's ORIGIN module rather
 *  than a name match alone (kills "local function named unserialize" FPs; enables destructured-import
 *  SSTI like `import { compile } from "handlebars"`). Covers default/named/namespace imports and
 *  `const x = require("m")` / `const { a } = require("m")` / `const x = require("m").y`. */
function collectImports(ast: Node): FileImports {
  const byName = new Map<string, string>();
  const modules = new Set<string>();
  const reqMod = (call: any): string | null =>
    call?.type === "CallExpression" && call.callee?.name === "require" && call.arguments?.[0]?.type === "Literal"
      ? String(call.arguments[0].value) : null;
  walk.simple(ast as any, {
    ImportDeclaration(n: any) {
      const mod = n.source?.value != null ? String(n.source.value) : "";
      if (!mod) return;
      modules.add(mod);
      for (const s of n.specifiers ?? []) { const l = s.local?.name; if (l) byName.set(l, mod); }
    },
    VariableDeclarator(n: any) {
      const init = n.init;
      const direct = reqMod(init); // const x = require("m")
      const viaMember = init?.type === "MemberExpression" ? reqMod(init.object) : null; // const x = require("m").y
      const mod = direct ?? viaMember;
      if (!mod) return;
      modules.add(mod);
      if (n.id?.type === "Identifier") byName.set(n.id.name, mod);
      else if (direct && n.id?.type === "ObjectPattern") // const { a, b: c } = require("m")
        for (const p of n.id.properties ?? []) { const l = p.value?.name ?? p.key?.name; if (l) byName.set(l, mod); }
    },
  });
  return { byName, modules };
}

/** File-level `const NAME = "literal"` and `const NAME = [ ... ]` bindings — lets the arg-injection sink
 *  resolve a program name hoisted to a const (`const GIT = "git"`) and an args array built one line above
 *  the call (`const argv = ["clone", url]`). Flow-insensitive; last writer wins. */
function collectConstBindings(ast: Node): { str: Map<string, string>; arr: Map<string, Node> } {
  const str = new Map<string, string>();
  const arr = new Map<string, Node>();
  walk.simple(ast as any, {
    VariableDeclarator(n: any) {
      if (n.id?.type !== "Identifier") return;
      if (n.init?.type === "Literal" && typeof n.init.value === "string") str.set(n.id.name, n.init.value);
      else if (n.init?.type === "ArrayExpression") arr.set(n.id.name, n.init);
    },
  });
  return { str, arr };
}

/** Resolve a child_process program argument to its basename: a string literal, a no-substitution template
 *  literal, or a const-bound string; strips a path prefix and a Windows executable suffix (`/usr/bin/git`,
 *  `git.exe` -> `git`). Returns "" if it is not a static string. */
function argvProgramName(node: Node | undefined, constStr: Map<string, string>): string {
  let s: string | undefined;
  if (node?.type === "Literal" && typeof node.value === "string") s = node.value;
  else if (node?.type === "Identifier") s = constStr.get(node.name);
  else if (node?.type === "TemplateLiteral" && (node.expressions?.length ?? 0) === 0 && (node.quasis?.length ?? 0) === 1)
    s = node.quasis[0]?.value?.cooked ?? node.quasis[0]?.value?.raw;
  if (s == null) return "";
  const base = s.split(/[\\/]/).pop() || "";
  return base.replace(/\.(exe|cmd|bat|com|ps1)$/i, "");
}

/** An end-of-options `--` sentinel: an inline string literal, or a const-bound one (`const SEP = "--"`). */
function isDoubleDash(el: Node | undefined, constStr: Map<string, string>): boolean {
  if (el?.type === "Literal") return el.value === "--";
  if (el?.type === "Identifier") return constStr.get(el.name) === "--";
  return false;
}

/** True if a bouncing guard in `fn` rejects a leading-`-` value for the element's name — a valid
 *  arg-injection remediation (`if (/^-/.test(ref)) throw`, `if (ref.startsWith("-")) return`,
 *  `if (ref[0] === "-") throw`). The generic guard engine already credits startsWith/match by dropping
 *  the name from taint; this also credits the idiomatic `/^-/.test(x)` form it leaves tainted. */
function leadingDashGuarded(fn: Node, el: Node | undefined): boolean {
  const key = el?.type === "Identifier" ? el.name : memberName(el);
  if (!key) return false;
  const refsKey = (node: any): boolean => {
    if (!node) return false;
    if (node.type === "Identifier") return node.name === key;
    const mn = memberName(node);
    return !!mn && (mn === key || mn.startsWith(`${key}.`));
  };
  const leadingDashRegex = (node: any) =>
    node?.type === "Literal" && node.regex && /^\^?\\?-/.test(String(node.regex.pattern));
  let guarded = false;
  walk.simple(fn as any, {
    IfStatement(n: any) {
      if (!bounces(n.consequent)) return;
      walk.simple(n.test as any, {
        CallExpression(c: any) {
          const p = c.callee?.property?.name;
          if (p === "startsWith" && refsKey(c.callee?.object) && c.arguments?.[0]?.type === "Literal" && String(c.arguments[0].value).startsWith("-")) guarded = true;
          if (p === "test" && leadingDashRegex(c.callee?.object) && (c.arguments ?? []).some(refsKey)) guarded = true;
          if (p === "match" && refsKey(c.callee?.object) && (c.arguments ?? []).some(leadingDashRegex)) guarded = true;
        },
        BinaryExpression(b: any) {
          if (b.operator !== "===" && b.operator !== "==") return;
          const isDash = (x: any) => x?.type === "Literal" && x.value === "-";
          const firstChar = (x: any) =>
            (x?.type === "MemberExpression" && x.computed && x.property?.type === "Literal" && x.property.value === 0 && refsKey(x.object)) ||
            (x?.type === "CallExpression" && x.callee?.property?.name === "charAt" && refsKey(x.callee?.object));
          if ((firstChar(b.left) && isDash(b.right)) || (firstChar(b.right) && isDash(b.left))) guarded = true;
        },
      });
    },
  });
  return guarded;
}

/** Names CONTENT-validated by a bouncer guard: `if (!isApifyApiUri(uri)) throw`, `if (!x.startsWith(B))
 *  return`, `if (RE.test(x)) throw`, `if (!allow.has(host)) throw`. A bare presence/null check does NOT
 *  count (clearing it would miss real injection). Flow-insensitive, like the sanitizer-wrapper handling. */
const VALIDATOR_METHOD = /^(startsWith|endsWith|includes|match|test|has|search|indexOf|every|some)$/;
/** Tainted names a single `if (...) throw/return` test CONTENT-validates: the args of a predicate or
 *  `allow.has(x)` / `RE.test(x)` call, and the receiver of `x.startsWith(B)`. A bare presence/null check
 *  yields none. Shared by the general guard-by-throw clearing and the SSRF allowlist handling.
 *
 *  Only a bare `Identifier` arg clears the name — `validatePath(args.projectPath)` guards the property
 *  path, not the whole `args` object; walking into a MemberExpression base and clearing `args` falsely
 *  invalidated every downstream `args.anythingElse` and missed real CVEs where a handler validates one
 *  field of its input and then uses another. Same rule for the receiver of a validator method call. */
function contentValidatedInTest(test: Node, taint: Set<string>, skipWeakShell = false, allowTestInNegated = false): Set<string> {
  const validated = new Set<string>();
  const addIfTaintedIdent = (node: Node | undefined) => {
    if (node?.type === "Identifier" && taint.has(node.name)) validated.add(node.name);
  };
  walk.simple(test as any, {
    CallExpression(c: any) {
      // A content validator whose NAME hints at command/shell allowlisting (`isCommandAllowed`,
      // `isShellAllowed`, `canExec`, `commandIsSafe`, …) is a prefix/membership check far more often
      // than a shell-safety check: e.g. `allowedCommands.some(a => cmd.split(" ")[0] === a)` lets
      // `git ; rm -rf /` pass the guard but still reach `execAsync(cmd)` as a shell injection
      // (CVE-2026-7593 / command-executor-mcp-server). For cmd/code-exec sinks we skip these
      // "weak shell guards" and keep the value tainted; other sinks (path/SQL/SSRF) still clear.
      if (skipWeakShell) {
        const name = memberName(c.callee) || (c.callee?.type === "Identifier" ? c.callee.name : "");
        if (/(?:^|\.)(?:is|can|has|check|verify|ensure|require)\w*(?:Command|Cmd|Shell|Exec|Script)\w*$|(?:^|\.)\w*(?:Command|Cmd|Shell|Exec|Script)\w*(?:IsAllowed|Allowed|Valid|Safe)$/i.test(name)) return;
      }
      // `re.test(x)` is polarity-ambiguous. In the POSITIVE form it is usually a blocklist
      // (`if (BAD.some(re => re.test(x))) throw`) whose surviving branch keeps x raw —
      // MCPGoat's SQLi challenge is the canonical example. In the NEGATED form it is usually
      // an allowlist (`if (!/^[a-z0-9]+$/.test(name)) throw`) whose surviving x is good.
      // guardValidatedNames carries the negation parity through `allowTestInNegated`.
      const methodName = c.callee?.type === "MemberExpression" ? (c.callee.property?.name ?? "") : "";
      if (methodName === "test" && !allowTestInNegated) return;
      for (const a of c.arguments ?? []) addIfTaintedIdent(a); // predicate(x) / allow.has(x)
      if (c.callee?.type === "MemberExpression" && VALIDATOR_METHOD.test(methodName)) addIfTaintedIdent(c.callee.object); // x.startsWith(B)
    },
  });
  return validated;
}
function guardValidatedNames(fn: Node, taint: Set<string>, skipWeakShell = false): Set<string> {
  const validated = new Set<string>();
  // Only credit guards whose bounce dominates the rest of the function body — i.e. the
  // if-throw/return sits at the TOP of the fn's own block. A guard nested inside another
  // branch (e.g. MCPGoat's `if (lvl === "secure") { if (!/.../.test(host)) return; ... }`
  // with execAsync still reachable from the outer scope after the whole if-tree) validates
  // the arg only for that branch, not for sinks outside it. This flat-walk heuristic avoids
  // a full dominator analysis at the cost of being conservative: a guard-then-sink that
  // lives entirely inside one branch stays un-credited (falls back to the sink firing),
  // which is the FP-averse direction for a lead generator.
  const body = (fn as any).body;
  const stmts: Node[] = Array.isArray(body?.body) ? body.body : [];
  const creditFromStmt = (stmt: Node) => {
    if (stmt?.type !== "IfStatement" || !bounces(stmt.consequent)) return;
    // `if (!X) throw` carries allowlist polarity → credit `.test()` args as validated.
    // `if (X) throw` is a positive-form guard → leave `.test()` ambiguous and un-credited.
    // Logical-AND / OR at the top level is treated as positive (too varied to analyse).
    const negated = stmt.test?.type === "UnaryExpression" && stmt.test.operator === "!";
    const inner = negated ? stmt.test.argument : stmt.test;
    for (const v of contentValidatedInTest(inner, taint, skipWeakShell, negated)) validated.add(v);
  };
  for (const stmt of stmts) {
    creditFromStmt(stmt);
    // A `try { guard; … }` at the top level still logically runs its guard once on entry;
    // credit guards directly at the start of the try block too, mirroring the fn-body shape.
    if (stmt?.type === "TryStatement" && Array.isArray(stmt.block?.body)) {
      for (const inner of stmt.block.body) creditFromStmt(inner);
    }
  }
  return validated;
}
/** Tainted names content-validated UNDER a negation (`if (!allow.has(x)) throw`, `if (!x.startsWith(B))
 *  return`). This is the allowlist/origin-check polarity — the guard REJECTS when the check fails, so the
 *  value that survives is known-good. A positive membership that bounces (`if (bad.includes(x)) throw`) is
 *  a blocklist, not an allowlist, and must NOT be cleared this way. */
function negatedContentValidated(test: Node, taint: Set<string>): Set<string> {
  const out = new Set<string>();
  walk.simple(test as any, {
    UnaryExpression(u: any) {
      if (u.operator === "!") for (const v of contentValidatedInTest(u.argument, taint)) out.add(v);
    },
  });
  return out;
}

/** Taint propagation WITHOUT guard-clearing — the raw reachable set. */
function propagate(fn: Node, sources: string[]): Set<string> {
  const taint = new Set<string>(sources);
  for (let pass = 0; pass < 6; pass++) {
    const before = taint.size;
    walk.simple(fn as any, {
      VariableDeclarator(n: any) {
        if (!n.init || isSanitized(n.init) || !flowRefsTaint(n.init, taint)) return;
        // Bare identifier: `const x = tainted` -> x is tainted.
        if (n.id?.type === "Identifier") { taint.add(n.id.name); return; }
        // Destructuring: `const { folderPath } = args`, `const { reasoning, code } = schema.parse(args)`,
        // `const [a, ...rest] = tainted` — every binding carries a slice of attacker input. Without this
        // the handler pattern `const { name, arguments: args } = request.params` silently stopped taint.
        for (const nm of paramNames(n.id)) taint.add(nm);
      },
      AssignmentExpression(n: any) {
        if (!n.right || isSanitized(n.right) || !flowRefsTaint(n.right, taint)) return;
        if (n.left?.type === "Identifier") { taint.add(n.left.name); return; }
        // Reassignment via destructuring: `({ folderPath } = args)`.
        for (const nm of paramNames(n.left)) taint.add(nm);
      },
    });
    if (taint.size === before) break;
  }
  return taint;
}

function taintOf(fn: Node, sources: string[]): { taint: Set<string>; cmdTaint: Set<string> } {
  const raw = propagate(fn, sources);
  const taint = new Set(raw);
  // a bouncer guard that content-validates a tainted value clears it downstream (guard-by-throw)
  for (const v of guardValidatedNames(fn, raw)) taint.delete(v);
  // cmdTaint: same, but weak-shell-named guards are NOT trusted (see contentValidatedInTest).
  // Used only for cmd-injection and code-exec sinks; everything else still reads `taint`.
  const cmdTaint = new Set(raw);
  for (const v of guardValidatedNames(fn, raw, true)) cmdTaint.delete(v);
  return { taint, cmdTaint };
}

// ---- SSRF-guard awareness (seed: mcp-sanitizer GHSA-4mfg-r38w-w8fg) --------
// A private-network/loopback BLOCKLIST guard is the common SSRF defense, but it is only as good as
// the forms it rejects. The mcp-sanitizer bug allowed loopback via bracketed IPv6 ([::1]) and an
// explicit port; the whole bypass class is IPv6 loopback (::1), IPv4-mapped (::ffff:127.0.0.1),
// 0.0.0.0, and decimal/hex/octal-encoded IPs — plus NOT re-checking the host after a redirect.
// So: a guard that names loopback/private forms but MISSES those is still a live SSRF (guard-bypass);
// an ALLOWLIST guard (startsWith(base) / isApiHost / host === "api.github.com") is the correct
// defense and must stay clean — it never names the blocklist forms, so it is not mistaken for one.

/** A guard whose intent is to REJECT loopback/private destinations (blocklist-style). */
const SSRF_BLOCKLIST = /localhost|127\.0\.0|0\.0\.0\.0|::1|169\.254|metadata|isprivate|isloopback|loopback|blockprivate|is[-_]?internal|\bprivate\b|\binternal\b|ssrf|\b10\.0\.0|192\.168|172\.1[6-9]/i;
/** Delegation to a library/primitive that handles the full private-IP space is treated as complete. */
const SSRF_ROBUST = /ipaddr|is[-_]?ip\b|netmask|cidr|ip[-_]?range[-_]?check|private[-_]?ip|net\.isip|ssrf[-_]?(req[-_]?)?filter|request[-_]?filtering|blockedcidr/i;
const SSRF_IPV6_LOOPBACK = /::1/;
const SSRF_ALLZEROS = /0\.0\.0\.0/;
const SSRF_MAPPED = /::ffff|ipv4[-_]?mapped|\bmapped\b/i;

/** Lowercased bag of identifiers + string/regex/numeric literal text under a node (and, one hop deep,
 *  the bodies of resolvable predicate functions it calls) — enough to judge what a guard covers. */
function guardTokens(node: Node | undefined, idx: Map<string, IndexedFn[]>, depth = 0): string {
  if (!node) return "";
  const parts: string[] = [];
  walk.simple(node as any, {
    Identifier(x: any) { parts.push(x.name); },
    Literal(x: any) { if (x.regex) parts.push(x.regex.pattern); else if (x.value != null) parts.push(String(x.value)); },
    TemplateLiteral(x: any) { for (const q of x.quasis ?? []) parts.push(q.value?.cooked ?? q.value?.raw ?? ""); },
  });
  if (depth < 1) {
    walk.simple(node as any, {
      CallExpression(c: any) {
        const r = resolveCall(c.callee, idx);
        if (r) parts.push(guardTokens(r.fn.body, idx, depth + 1));
      },
    });
  }
  return parts.join(" ").toLowerCase();
}

/** Classify a guard's SSRF coverage from its tokens: not an SSRF blocklist guard, a complete one, or
 *  an incomplete one (names loopback/private but misses the IPv6/mapped/0.0.0.0 bypass forms). */
function ssrfGuardCoverage(tokens: string): "none" | "complete" | "incomplete" {
  if (SSRF_ROBUST.test(tokens)) return "complete"; // delegates to a full private-IP library — correct
  if (!SSRF_BLOCKLIST.test(tokens)) return "none"; // allowlist / unrelated guard — correct defense, leave clean
  const covers = SSRF_IPV6_LOOPBACK.test(tokens) && SSRF_ALLZEROS.test(tokens) && SSRF_MAPPED.test(tokens);
  return covers ? "complete" : "incomplete";
}

/** SSRF guards usually validate a value DERIVED from the URL (`new URL(url).hostname`) while the
 *  original `url` is what gets fetched, so a per-name check misses the link. We group tainted names
 *  into derivation components (a var is unioned with the tainted names in its initializer) and judge
 *  a guard against the whole component: a COMPLETE guard makes the component `safe` (suppress SSRF —
 *  the hardened-server negative control), an INCOMPLETE one makes it `weak` (still a live bypass).
 *  Coarse at the param level (two distinct user URLs in one handler share the param root), which is a
 *  rare, deliberate false-NEGATIVE in line with this scanner's FP-aversion — never a false alarm. */
function ssrfGuardSets(fn: Node, sources: string[], idx: Map<string, IndexedFn[]>): { safe: Set<string>; weak: Set<string> } {
  const raw = propagate(fn, sources);
  const parent = new Map<string, string>();
  const find = (x: string): string => {
    if (!parent.has(x)) parent.set(x, x);
    let r = x;
    while (parent.get(r) !== r) r = parent.get(r)!;
    parent.set(x, r);
    return r;
  };
  const union = (a: string, b: string) => { parent.set(find(a), find(b)); };
  const taintedIdsIn = (node: Node | undefined): string[] => {
    const out: string[] = [];
    if (node) walk.simple(node as any, { Identifier(x: any) { if (raw.has(x.name)) out.push(x.name); } });
    return out;
  };
  for (const n of raw) find(n);
  walk.simple(fn as any, {
    VariableDeclarator(n: any) { if (n.id?.type === "Identifier" && raw.has(n.id.name)) for (const s of taintedIdsIn(n.init)) union(n.id.name, s); },
    AssignmentExpression(n: any) { if (n.left?.type === "Identifier" && raw.has(n.left.name)) for (const s of taintedIdsIn(n.right)) union(n.left.name, s); },
  });
  const safeRoots = new Set<string>(), weakRoots = new Set<string>();
  walk.simple(fn as any, {
    IfStatement(n: any) {
      if (!bounces(n.consequent)) return;
      const cov = ssrfGuardCoverage(guardTokens(n.test, idx));
      if (cov === "none") {
        // Not a loopback/private blocklist. A NEGATED content check (`if (!host in ALLOW) throw`,
        // `if (!url.startsWith(base)) return`) is an allowlist / origin check — the correct SSRF defense —
        // so it clears the whole derivation component (the guard sits on `new URL(url).hostname` while
        // `url` is fetched). Polarity matters: a positive membership that bounces (`if (bad.includes(host))
        // throw`) is a blocklist whose coverage we simply couldn't read (e.g. the list is a separate var),
        // so it is left tainted, not cleared.
        for (const v of negatedContentValidated(n.test, raw)) safeRoots.add(find(v));
        return;
      }
      for (const v of taintedIdsIn(n.test)) (cov === "complete" ? safeRoots : weakRoots).add(find(v));
    },
  });
  const safe = new Set<string>(), weak = new Set<string>();
  for (const n of raw) {
    const r = find(n);
    if (safeRoots.has(r)) safe.add(n);
    else if (weakRoots.has(r)) weak.add(n);
  }
  return { safe, weak };
}

// ---- project function index (for cross-function resolution) ----------------

interface IndexedFn { fn: Node; file: string; }

/** name / "Obj.method" -> function node(s). Ambiguous names (>1) are left unresolved to avoid FPs. */
/** Project-wide set of local names bound to a child_process command sink via an alias:
 *  `const execAsync = promisify(exec)`, `const execAsync = util.promisify(exec)`, or
 *  `import { exec as runCmd } from "child_process"` / `const { exec: runCmd } = require("child_process")`.
 *  Treated as CP_BARE sinks at the call site so handlers that use these aliases
 *  (godot-mcp, command-executor-mcp-server) are not silently clean. */
function buildCmdAliasIndex(parsed: Array<{ file: string; ast: Node }>): Set<string> {
  const CP_SINK_NAME = /^(exec|execSync|execFile|execFileSync|spawn|spawnSync|fork)$/;
  const aliases = new Set<string>();
  const fromPromisify = (init: Node | undefined): boolean => {
    if (!init || init.type !== "CallExpression") return false;
    const name = memberName(init.callee) || (init.callee?.type === "Identifier" ? init.callee.name : "");
    if (!/(^|\.)promisify$/.test(name)) return false;
    const a = (init.arguments ?? [])[0];
    const argName = a?.type === "Identifier" ? a.name : memberName(a);
    return !!argName && CP_SINK_NAME.test(argName.replace(/^.*\./, ""));
  };
  for (const { ast } of parsed) {
    walk.simple(ast as any, {
      VariableDeclarator(n: any) {
        if (n.id?.type === "Identifier" && fromPromisify(n.init)) aliases.add(n.id.name);
        // `const { exec: runCmd, execSync: runCmdSync } = require("child_process")`
        if (n.id?.type === "ObjectPattern" && n.init?.type === "CallExpression") {
          const callName = n.init.callee?.name;
          const mod = (n.init.arguments ?? [])[0];
          if (callName === "require" && mod?.type === "Literal" && /^(node:)?child_process$/.test(String(mod.value))) {
            for (const p of n.id.properties ?? []) {
              const k = p.key?.name ?? p.key?.value;
              const v = p.value;
              if (typeof k === "string" && CP_SINK_NAME.test(k) && v?.type === "Identifier") aliases.add(v.name);
            }
          }
        }
      },
      // `import { exec as runCmd } from "child_process"`
      ImportDeclaration(n: any) {
        const mod = n.source?.value;
        if (!/^(node:)?child_process$/.test(String(mod))) return;
        for (const s of n.specifiers ?? []) {
          if (s.type !== "ImportSpecifier") continue;
          const importedName = s.imported?.name;
          const localName = s.local?.name;
          if (CP_SINK_NAME.test(importedName) && localName && localName !== importedName) aliases.add(localName);
        }
      },
    });
  }
  return aliases;
}

function buildIndex(parsed: Array<{ file: string; ast: Node }>): Map<string, IndexedFn[]> {
  const idx = new Map<string, IndexedFn[]>();
  const add = (key: string, fn: Node, file: string) => {
    if (!key || !fn) return;
    const list = idx.get(key) ?? [];
    list.push({ fn, file });
    idx.set(key, list);
  };
  const isFn = (n: Node | undefined) => n && (n.type === "ArrowFunctionExpression" || n.type === "FunctionExpression");
  // Object properties bound to a bare Identifier (`{ handler: getFigmaData }`) are indexed as
  // aliases to resolve later — the referenced function might be defined later in the same file,
  // so we resolve these in a second pass after all top-level fns are in the index.
  const aliasBindings: Array<{ key: string; target: string; file: string }> = [];
  const indexObjectExpr = (name: string, obj: any, file: string) => {
    for (const p of obj.properties ?? []) {
      const k = p.key?.name ?? p.key?.value;
      if (typeof k !== "string") continue;
      if (isFn(p.value)) add(`${name}.${k}`, p.value, file);
      // `handler: funcName` — the tool-object pattern used by figma-mcp/Figma-Context-MCP,
      // where the registration site passes `tool.handler` into `server.tool(..., tool.handler)`
      // and the function body lives elsewhere. Without this the forward from the handler
      // arrow dies at `getFigmaDataTool.handler(args, ...)` and the real sink is never reached.
      else if (p.value?.type === "Identifier") aliasBindings.push({ key: `${name}.${k}`, target: p.value.name, file });
    }
  };
  for (const { file, ast } of parsed) {
    walk.simple(ast as any, {
      FunctionDeclaration(n: any) { if (n.id?.name) add(n.id.name, n, file); },
      VariableDeclarator(n: any) {
        if (n.id?.type !== "Identifier" || !n.init) return;
        if (isFn(n.init)) add(n.id.name, n.init, file);
        else if (n.init.type === "ObjectExpression") indexObjectExpr(n.id.name, n.init, file);
      },
      // Late binding: `let handle: Handle | null = null; handle = { all: (sql) => ... }`.
      // MCPGoat's SQLi challenge shape — the ObjectExpression is attached to a pre-declared
      // let via assignment, not at declaration. Without this the cross-closure `handle.all(sql)`
      // call target can't be resolved.
      AssignmentExpression(n: any) {
        if (n.operator !== "=" || n.left?.type !== "Identifier") return;
        if (isFn(n.right)) add(n.left.name, n.right, file);
        else if (n.right?.type === "ObjectExpression") indexObjectExpr(n.left.name, n.right, file);
      },
      MethodDefinition(n: any) { // class methods: X.method via the enclosing class name is hard; index bare method name
        if (n.key?.name && isFn(n.value)) add(n.key.name, n.value, file);
      },
    });
  }
  // Second pass: resolve `handler: fnName` aliases against the now-complete function index.
  for (const { key, target, file } of aliasBindings) {
    const hit = idx.get(target);
    // Only unambiguous resolutions get aliased — mirrors resolveCall's unique-only rule.
    if (hit && hit.length === 1) {
      const existing = idx.get(key) ?? [];
      existing.push(hit[0]);
      idx.set(key, existing);
    }
  }
  return idx;
}

/** Resolve a call's callee to a unique indexed function (dotted name > property name > identifier). */
function resolveCall(callee: Node, idx: Map<string, IndexedFn[]>): IndexedFn | null {
  const keys: string[] = [];
  const dotted = memberName(callee);
  if (dotted) keys.push(dotted);
  if (callee?.type === "MemberExpression" && !callee.computed && callee.property?.name) keys.push(callee.property.name);
  if (callee?.type === "Identifier") keys.push(callee.name);
  for (const k of keys) {
    const hit = idx.get(k);
    if (hit && hit.length === 1) return hit[0]; // unique only — ambiguous names skipped
  }
  return null;
}

// ---- sinks -----------------------------------------------------------------

const CP_METHOD = /^(exec|execSync|execFile|execFileSync|spawn|spawnSync|fork)$/;
const CP_BARE = /^(exec|execSync|execFile|execFileSync|spawn|spawnSync|execa|execaSync|execaCommand|execaCommandSync|\$)$/;
const CP_OBJ = /(^|\.)(cp|childProcess|child_process|execa|shell|shelljs|sh|zx)$/i;
// Argument/flag injection (CWE-88): a FIXED dangerous CLI in argv form with a tainted value in a later
// arg slot and no `--` end-of-options sentinel before it parses a `-`-prefixed value as an OPTION
// (file-write/exec/config flags), not data. Mirrors py/mcpscan.py Rule A. ffmpeg intentionally excluded.
const DANGEROUS_CLI = new Set(["git", "tar", "curl", "rsync", "find"]);
// ARGV-form child_process sinks: arg0 is a fixed program, arg1 a separate args array, NO shell. Only
// these take an argv array (so arg-injection applies). exec/execSync/execaCommand*/`$` are SHELL-form
// (arg0 is a command string; a 2nd arg is options, not argv) -> cmd-injection, never arg-injection.
const CP_ARGV_FORM = /^(execFile|execFileSync|spawn|spawnSync|fork|execa|execaSync)$/;
// Unsafe deserializers (CWE-502): node-serialize.unserialize (CVE-2017-5941) and funcster
// .deepDeserialize reconstruct arbitrary objects and execute embedded function bodies = RCE.
const DESER_METHOD = /^(unserialize|deepDeserialize)$/;
// The deser sink fires only when the callee/receiver resolves to one of THESE modules (origin-gated),
// never on a name match alone — so a project-local `function unserialize` or a safe `php-serialize`
// import is not a false RCE. node-serialize revives function bodies (CVE-2017-5941); funcster/cryo too.
const DESER_RISKY_MOD = /^(node-serialize|node_serialize|funcster|cryo)$/i;
// SSTI (CWE-1336): template engines that compile a template string into executable JS. Origin-gated:
// the call fires only when the receiver (or the bare, destructured-imported callee) resolves to one of
// THESE modules — so a local `const _ = {template}` or an unrelated `.render` never matches, and a
// destructured `import { compile } from "handlebars"` DOES. Each engine's RCE-capable compile methods:
const TPL_MODULES: Array<{ mod: RegExp; engine: string; methods: Set<string> }> = [
  { mod: /^(lodash|lodash\.template|underscore)$/i, engine: "lodash", methods: new Set(["template"]) },
  { mod: /^(handlebars|hbs|express-handlebars)$/i, engine: "handlebars", methods: new Set(["compile", "precompile"]) },
  { mod: /^ejs$/i, engine: "ejs", methods: new Set(["render", "compile"]) },
  { mod: /^(pug|jade)$/i, engine: "pug", methods: new Set(["render", "compile"]) },
];
const FS_METHOD = /^(readFile|readFileSync|writeFile|writeFileSync|appendFile|appendFileSync|createReadStream|createWriteStream|open|openSync|readdir|readdirSync|unlink|unlinkSync|rm|rmSync|stat|statSync|realpath|readlink|copyFile|copyFileSync)$/;
const FS_OBJ = /(^|\.)(fs|fsp|fsPromises|promises)$/i;
// Distinctive fs names used as a BARE call via a named import (`import { readFileSync } from "node:fs"`).
// Restricted to the unambiguous ones (Sync variants, create*Stream, readFile/writeFile/appendFile) so a
// bare generic `open`/`stat`/`rm` is NOT mistaken for fs. Mirrors CP_BARE for child_process.
const FS_BARE = /^(readFile|readFileSync|writeFile|writeFileSync|appendFile|appendFileSync|createReadStream|createWriteStream|readdirSync|unlinkSync|rmSync|realpathSync|copyFileSync)$/;
const NET_OBJ = /(^|\.)(axios|got|http|https|needle|superagent|undici|ky)$/i;
const NET_METHOD = /^(get|post|put|patch|delete|request|fetch|head)$/;
// `prepare` is a sink too: better-sqlite3 / node:sqlite / sqlite3 all take the SQL as the only
// prepare() argument, so a tainted template-built `db.prepare(\`SELECT … ${x}…\`)` is injectable
// even before the downstream .all()/.get()/.run()/.each(). Adding it here catches the pattern
// MCPGoat demonstrates (`handle = { all: (sql) => db.prepare(sql).all() }`) and the many node
// sqlite handlers that call `prepare` directly with a built string.
const SQL_METHOD = /^(query|execute|unsafe|raw|prepare)$/;
const SQL_OBJ = /(^|\.)(db|database|conn|connection|pool|client|sequelize|knex|sql|prisma|pg|mysql|sqlite|cursor)$/i;

// prototype pollution (CWE-1321): a RECURSIVE deep-merge / nested-set fed attacker data walks the input's
// keys into the target, so a `__proto__` key reaches Object.prototype. Scoped to the genuinely-recursive
// helpers (not shallow Object.assign / Map.set / res.set, which would be noise).
const MERGE_SINK = /^(merge|mergeWith|deepMerge|deepmerge|defaultsDeep|mergeDeep|setWith)$/;
// ReDoS (CWE-1333): string methods whose first arg is the regex/pattern.
const REDOS_PAT_METHOD = /^(match|matchAll|search|replace|replaceAll|split)$/;
// A regex literal with catastrophic backtracking: a quantified group that itself contains a quantifier,
// or an alternation of the same atom under a quantifier — `(a+)+`, `(a*)*`, `(.*)*`, `(a|a)*`.
const EVIL_REGEX = /\([^()]*[+*][^()]*\)[+*?]|\(([^()|]+)\|\1\)[+*]/;

/** True when a regex LITERAL argument has an evil (catastrophic-backtracking) shape. */
function isEvilRegexLiteral(n: Node | undefined): boolean {
  return !!n && n.type === "Literal" && !!n.regex && EVIL_REGEX.test(n.regex.pattern ?? "");
}
/** A function that defends against prototype pollution anywhere (so merge/set sinks in it are suppressed):
 *  a `__proto__`/`constructor`/`prototype` key check, a null-prototype object, a Map, or hasOwnProperty. */
function hasProtoGuard(fn: Node, idx?: Map<string, IndexedFn[]>, depth = 0): boolean {
  let g = false;
  walk.simple(fn as any, {
    Literal(x: any) { if (typeof x.value === "string" && /^(__proto__|constructor|prototype)$/.test(x.value)) g = true; },
    Identifier(x: any) { if (/^(hasOwnProperty|getOwnPropertyNames|freeze)$/.test(x.name)) g = true; },
    NewExpression(x: any) { if ((x.callee?.name ?? memberName(x.callee)) === "Map") g = true; },
    CallExpression(x: any) { if (memberName(x.callee) === "Object.create" && x.arguments?.[0]?.type === "Literal" && x.arguments[0].value === null) g = true; },
  });
  // The merge/set sink is often a user-defined helper (`merge`, `deepMerge`) that carries its OWN
  // `__proto__`/`constructor` key guard; descend one hop into resolvable calls so a guard in the
  // helper body suppresses the sink, matching how guardTokens resolves SSRF predicates.
  if (!g && idx && depth < 1) {
    walk.simple(fn as any, {
      CallExpression(c: any) {
        const r = resolveCall(c.callee, idx);
        if (r && hasProtoGuard(r.fn.body, idx, depth + 1)) g = true;
      },
    });
  }
  return g;
}

function isConcatOrTemplate(n: Node | undefined): boolean {
  return !!n && (n.type === "TemplateLiteral" || (n.type === "BinaryExpression" && n.operator === "+"));
}

/** Names assigned from a template/concat that interpolates tainted data — i.e. a SQL string BUILT from
 *  tool input and stored in a variable before `query(sql)`. This catches the variable case (the inline
 *  `query(`…${x}`)` is caught directly) and, crucially, does NOT include a value passed straight through
 *  as a param (`query(sql, params)` where sql is the user's own raw SQL) — that is by-design arbitrary SQL. */
function strBuiltFromTaint(fn: Node, taint: Set<string>): Set<string> {
  const built = new Set<string>();
  const check = (name: string | undefined, init: Node | undefined) => {
    if (name && isConcatOrTemplate(init) && refsTaint(init, taint)) built.add(name);
  };
  walk.simple(fn as any, {
    VariableDeclarator(n: any) { if (n.id?.type === "Identifier") check(n.id.name, n.init); },
    AssignmentExpression(n: any) { if (n.left?.type === "Identifier") check(n.left.name, n.right); },
  });
  return built;
}

/** Ordered parts of a URL expression: a template literal or a `+`-concat chain. null if neither. */
function urlParts(node: Node | undefined): Array<{ text?: string; expr?: Node }> | null {
  if (!node) return null;
  if (node.type === "TemplateLiteral") {
    const parts: Array<{ text?: string; expr?: Node }> = [];
    const quasis = node.quasis ?? [], exprs = node.expressions ?? [];
    for (let i = 0; i < quasis.length; i++) {
      parts.push({ text: quasis[i]?.value?.cooked ?? quasis[i]?.value?.raw ?? "" });
      if (i < exprs.length) parts.push({ expr: exprs[i] });
    }
    return parts;
  }
  if (node.type === "BinaryExpression" && node.operator === "+") {
    const flat: Node[] = [];
    const flatten = (n: Node) => { if (n?.type === "BinaryExpression" && n.operator === "+") { flatten(n.left); flatten(n.right); } else flat.push(n); };
    flatten(node);
    return flat.map((n) => (n.type === "Literal" && typeof n.value === "string") ? { text: n.value } : { expr: n });
  }
  return null;
}

/** Where attacker taint lands in a URL expression: "host" (controls scheme/authority → real SSRF) vs
 *  "path" (only a path/query suffix on a host fixed by a preceding literal or base-URL variable → not
 *  host control). null = not a URL expression / no taint in it. A fixed `scheme://host/` prefix, or ANY
 *  non-tainted expression before the first taint (a base-URL variable), closes the authority → "path". */
function classifyUrlTaint(node: Node | undefined, taint: Set<string>): "host" | "path" | null {
  const parts = urlParts(node);
  if (!parts) return null;
  let prefixText = "";
  let sawPrecedingExpr = false;
  for (const p of parts) {
    if (p.expr && refsTaint(p.expr, taint)) {
      if (sawPrecedingExpr) return "path";
      if (/:\/\/[^/]+\//.test(prefixText)) return "path";
      return "host";
    }
    if (p.text !== undefined) prefixText += p.text;
    else if (p.expr) sawPrecedingExpr = true;
  }
  return null;
}

/** Names assigned from a URL expression built on a FIXED host with taint only in the path (→ not SSRF
 *  host control). Lets `const u = `${base}${arg}`; fetch(u)` be classified at the sink. */
function urlPathOnlyNames(fn: Node, taint: Set<string>): Set<string> {
  const out = new Set<string>();
  const check = (name: string | undefined, init: Node | undefined) => {
    if (name && classifyUrlTaint(init, taint) === "path") out.add(name);
  };
  walk.simple(fn as any, {
    VariableDeclarator(n: any) { if (n.id?.type === "Identifier") check(n.id.name, n.init); },
    AssignmentExpression(n: any) { if (n.left?.type === "Identifier") check(n.left.name, n.right); },
  });
  return out;
}

interface Ctx {
  idx: Map<string, IndexedFn[]>;
  cmdAlias: Set<string>; // local names bound to a child_process sink (promisify/aliased import)
  out: Finding[];
  label: string; // handler label for attribution
  imports: FileImports; // per-file: local name -> module specifier (import / require), for origin-gated sinks
  constStr: Map<string, string>; // file-level `const X = "str"` bindings (program-name resolution)
  constArr: Map<string, Node>; // file-level `const X = [...]` array-literal bindings (argv resolution)
}

/** Analyze one function with a taint seed; emit sinks and recurse into forwarded functions.
 *  `seedPathOnly` names seed params whose taint is only a path suffix on a fixed host (forwarded from
 *  a caller that built the URL) — so a downstream `fetch(param)` is path manipulation, not host SSRF. */
function analyzeFn(fn: Node, seed: string[], file: string, ctx: Ctx, depth: number, visited: Set<Node>, via: string, seedPathOnly: string[] = [], sqlSeed: string[] = []): void {
  if (!fn || visited.has(fn) || depth > MAX_DEPTH) return;
  visited.add(fn);
  const { taint, cmdTaint } = taintOf(fn, seed);
  // SSRF-specific taint: drop names a COMPLETE private-net guard protects, re-add names only an
  // INCOMPLETE (bypassable) guard "cleared". Other sinks keep using `taint` (generic guard-clearing).
  const { safe: ssrfSafe, weak: ssrfWeak } = ssrfGuardSets(fn, seed, ctx.idx);
  const ssrfTaint = new Set<string>([...taint].filter((n) => !ssrfSafe.has(n)));
  for (const w of ssrfWeak) ssrfTaint.add(w);
  const sqlBuilt = strBuiltFromTaint(fn, taint);
  // Cross-forward inheritance: caller passed a template/concat-built SQL expression into a param.
  // That param's name is therefore "built from taint" in THIS function, so it fires a SQL sink
  // `db.prepare(param)` or forwards into `handle.all(param)` (MCPGoat cross-closure case).
  for (const s of sqlSeed) sqlBuilt.add(s);
  const protoGuarded = hasProtoGuard(fn, ctx.idx); // a __proto__/constructor key guard (here or in a resolved merge helper) suppresses merge sinks
  const pathOnly = new Set<string>(seedPathOnly);
  for (const n of urlPathOnlyNames(fn, taint)) pathOnly.add(n);
  const where = ctx.label + (via ? ` (via ${via})` : "");
  const tainted = (node: Node | undefined) => node && !isSanitized(node) && refsTaint(node, taint);
  // Shell/code-exec sinks don't trust weak-shell-named bouncers (e.g. `isCommandAllowed`): use cmdTaint.
  const cmdTainted = (node: Node | undefined) => node && !isSanitized(node) && refsTaint(node, cmdTaint);
  const ssrfTainted = (node: Node | undefined) => node && !isSanitized(node) && refsTaint(node, ssrfTaint);
  const refsSet = (node: Node | undefined, set: Set<string>) => {
    if (!node) return false;
    let hit = false;
    walk.simple(node as any, { Identifier(x: any) { if (set.has(x.name)) hit = true; } });
    return hit;
  };
  // classify a URL argument's taint position: "host" (real SSRF) | "path" (fixed host) | null.
  // Uses ssrfTaint so a complete-guard'd URL reads as untainted and a weak-guard'd one stays tainted.
  const urlClass = (a: Node | undefined): "host" | "path" | null => {
    const direct = classifyUrlTaint(a, ssrfTaint);
    if (direct) return direct;
    if (a?.type === "Identifier" && pathOnly.has(a.name)) return "path";
    return ssrfTainted(a) ? "host" : null;
  };
  // a SQL arg is injectable if it's an inline template/concat of taint, or a var built that way
  const sqlInterp = (a: Node | undefined) => isConcatOrTemplate(a) || (a?.type === "Identifier" && sqlBuilt.has(a.name));
  // Names bound in this function to `new RegExp(<dynamic>)` — regex objects whose pattern is built
  // at runtime from concatenated strings. A `tainted.match(name)` into such a dynamic regex is a
  // likely ReDoS vector when any string literal reachable through the regex construction carries a
  // catastrophic-backtracking shape; the TypeScript SDK's UriTemplate.match (CVE-2026-0621 /
  // GHSA-cqwc-fm46-7fff) is the canonical case — partToRegExp assembles `([^/]+(?:,[^/]+)*)` into
  // the pattern that match() compiles and runs against the attacker's URI.
  const dynamicRegexNames = new Set<string>();
  walk.simple(fn as any, {
    VariableDeclarator(d: any) {
      if (d.id?.type !== "Identifier" || d.init?.type !== "NewExpression") return;
      const name = d.init.callee?.name ?? memberName(d.init.callee) ?? "";
      if (!/^(?:.*\.)?RegExp$/.test(name)) return;
      const arg0 = d.init.arguments?.[0];
      if (arg0 && arg0.type !== "Literal") dynamicRegexNames.add(d.id.name);
    },
  });

  const emit = (id: string, cwe: string, severity: Severity, title: string, detail: string, line?: number) =>
    ctx.out.push({ id, cwe, severity, title: `${title} in MCP ${where}`, detail, file, line, handler: where });

  walk.simple(fn as any, {
    CallExpression(n: any) {
      const callee = n.callee;
      const args: Node[] = n.arguments ?? [];
      const bare = callee?.type === "Identifier" ? callee.name : "";
      const full = memberName(callee);
      const prop = callee?.type === "MemberExpression" ? (callee.property?.name ?? "") : "";
      const obj = callee?.type === "MemberExpression" ? memberName(callee.object) : "";

      // Shell-form vs argv-form (matches py/mcpscan.py). A shell-form sink runs a COMMAND STRING
      // (arg0) through a shell, so taint in arg0 injects. An argv-form sink (execFile*/spawn*/fork/
      // execa(file,args)) passes a fixed program + a separate args array with NO shell, so a tainted
      // ARGUMENT is inert — only a tainted PROGRAM (arg0) or an explicit `shell:true`/`shell:"<sh>"`
      // option injects. This kills the sweep's dominant cmd-inj FP (execFile/spawn with a resolved
      // binary + user data in the args array). The `sh -c <tainted>` pattern is a deliberate,
      // FP-averse false-negative, exactly as in the Python engine.
      const cpName = (CP_BARE.test(bare) || ctx.cmdAlias.has(bare)) ? bare : ((CP_METHOD.test(prop) && CP_OBJ.test(obj)) ? prop : "");
      if (cpName) {
        // Shell mode counts only when `shell:` is a provably-truthy literal (true or a non-empty
        // shell name like "sh"/"bash"). An IDENTIFIER (`shell: isWindows`), a conditional, or an
        // ObjectExpression value is inconclusive — treating it as shell made every cross-platform
        // launcher (`shell: isWindows` + argv array with user values) look like a shell string
        // injection (betterdb-inc/monitor FP). Fall back to the argv-form rule: only taint in
        // arg0 (the program) injects. The `sh -c <tainted>` pattern remains a deliberate FN here.
        const shellOpt = args.some((a) => a?.type === "ObjectExpression" &&
          (a.properties ?? []).some((p: Node) => (p.key?.name ?? p.key?.value) === "shell" &&
            p.value?.type === "Literal" &&
            (p.value.value === true || (typeof p.value.value === "string" && p.value.value.length > 0))));
        const hit = shellOpt ? args.some((a) => cmdTainted(a)) : cmdTainted(args[0]);
        if (hit)
          emit("cmd-injection", "CWE-78", "HIGH", "Tool input reaches a shell/command execution sink",
            `Attacker-influenced MCP input flows into \`${full || bare}(...)\`. A malicious tool call can inject OS commands. Use execFile with a fixed binary + array args, never a shell string.`, n.loc?.start.line);
        // Argument/flag injection (CWE-88) -- ARGV-FORM sinks only (execFile*/spawn*/fork/execa): arg0 is a
        // FIXED program, arg1 the args array, no shell. A tainted element in that array with no `--` sentinel
        // before it is parsed as a `-`-option by the dangerous CLI. Shell-form (exec/$) is cmd-injection
        // above, not here. The program is resolved through a const/path/`.exe` (so `const GIT="git"` and
        // `/usr/bin/git.exe` both count); the array through a const-bound local (`const argv=[...]`). A
        // leading-dash reject-guard (`/^-/.test(x)`, `x.startsWith("-")`, `x[0]==="-"`) clears the value.
        if (!shellOpt && !hit && CP_ARGV_FORM.test(cpName)) {
          const prog = argvProgramName(args[0], ctx.constStr);
          if (prog && DANGEROUS_CLI.has(prog)) {
            const argNode = args[1];
            const arr = argNode?.type === "ArrayExpression" ? argNode
              : (argNode?.type === "Identifier" ? ctx.constArr.get(argNode.name) : undefined);
            const fire = (detail: string) =>
              emit("arg-injection", "CWE-88", "HIGH", "Tool input is an unseparated argument to a dangerous CLI", detail, n.loc?.start.line);
            if (arr && arr.type === "ArrayExpression") {
              let seenDoubleDash = false;
              for (const el of (arr.elements ?? []) as Node[]) {
                if (isDoubleDash(el, ctx.constStr)) { seenDoubleDash = true; continue; }
                if (!seenDoubleDash && tainted(el) && !leadingDashGuarded(fn, el)) {
                  fire(`Attacker-influenced MCP input is passed to \`${prog}\` in \`${full || bare}(...)\` with no \`--\` end-of-options separator before it, so a value starting with \`-\` is parsed as a \`${prog}\` OPTION (file-write/exec/config flags), not data — argument injection. Insert a literal \`--\` before user arguments, or reject values beginning with \`-\`.`);
                  break;
                }
              }
            } else if (argNode && tainted(argNode) && !leadingDashGuarded(fn, argNode)) {
              // the WHOLE args array is attacker-controlled (`execFile("git", args.argv)`): strictly worse —
              // the attacker supplies every flag, and no inline `--` can be proven present.
              fire(`Attacker-influenced MCP input is the ENTIRE argument array of \`${prog}\` in \`${full || bare}(...)\` — the attacker supplies arbitrary \`-\`-options (e.g. \`--upload-pack=\`, \`-o\`), not just data. Build the array from fixed literals + validated values, and lead user data with a \`--\` separator.`);
            }
          }
        }
      }

      // `eval` / `Function` are bare globals; vm's `runInContext` / `runInNewContext` / `compileFunction`
      // are commonly used BOTH as `vm.runInContext(code, ctx)` (dotted) and as a bare call of a named
      // import (`import { runInContext } from "node:vm"; runInContext(code, ctx)` — CVE-2026-5059 /
      // aws-mcp). Match both shapes.
      const VM_SINK = /^(runInNewContext|runInContext|compileFunction)$/;
      if ((bare === "eval" || bare === "Function" || VM_SINK.test(bare) || /(^|\.)(runInNewContext|runInContext|compileFunction)$/.test(full)) && args.some((a) => cmdTainted(a)))
        emit("code-exec", "CWE-94", "HIGH", "Tool input reaches a code-execution sink",
          `Attacker-influenced MCP input flows into \`${full || bare}(...)\` — arbitrary code execution in the server process.`, n.loc?.start.line);

      const isFs = (FS_METHOD.test(prop) && FS_OBJ.test(obj)) || FS_BARE.test(bare);
      if (isFs && args[0] && !stripsTraversal(args[0]) && tainted(args[0]))
        emit("path-traversal", "CWE-22", "HIGH", "Tool input reaches a filesystem path sink",
          `Attacker-influenced MCP input is used as the path in \`${full}(...)\` with no traversal guard — a crafted \`../\` reads/writes arbitrary files. Resolve against a fixed root and reject paths that escape it.`, n.loc?.start.line);

      // `.fetch(remote, branch)` on a git-service receiver is simple-git's `git fetch`, not a
      // network fetch — don't flag SSRF. Mirrors the git-merge filter above.
      const gitFetchReceiver = prop === "fetch" && /(^|\.)(gitService|simpleGit|git|repo|repository|scm|nodegit|isomorphicGit)$/i.test(obj);
      const isNet = (bare === "fetch" || bare === "axios" || (NET_METHOD.test(prop) && NET_OBJ.test(obj)) || /(^|\.)fetch$/.test(full)) && !gitFetchReceiver;
      if (isNet && args[0]) {
        const cls = urlClass(args[0]);
        // a URL reachable only because an INCOMPLETE private-network guard "cleared" it = live bypass
        if (cls === "host" && refsSet(args[0], ssrfWeak)) emit("ssrf-guard-bypass", "CWE-918", "HIGH", "Outbound URL passes an incomplete SSRF guard",
          `Attacker-influenced MCP input is the URL of \`${full || bare}(...)\` behind a private-network/loopback guard that misses known bypass forms — IPv6 loopback \`[::1]\`, IPv4-mapped \`::ffff:127.0.0.1\`, \`0.0.0.0\`, and decimal/hex/octal-encoded IPs — and does not re-check the host after redirects (cf. mcp-sanitizer GHSA-4mfg-r38w-w8fg). Allowlist hosts, or normalize to a canonical IP and reject the full private range (use a vetted library), re-validating on every redirect.`, n.loc?.start.line);
        else if (cls === "host") emit("ssrf", "CWE-918", "HIGH", "Tool input controls an outbound request URL",
          `Attacker-influenced MCP input is the URL of \`${full || bare}(...)\` — SSRF: the attacker picks the destination (internal metadata endpoints, localhost services). Allowlist hosts.`, n.loc?.start.line);
        else if (cls === "path") emit("ssrf", "CWE-918", "MEDIUM", "Tool input is a path/query on a fixed-host URL",
          `Attacker-influenced MCP input is interpolated into the PATH/query of \`${full || bare}(...)\`, but the host is fixed (a literal or base-URL prefix precedes it) — not host-controlled SSRF. Still worth a path-traversal/parameter-tampering check; confirm the base host and that \`../\` can't redirect it.`, n.loc?.start.line);
        // Body-tainted SSRF fires only when the URL itself carries tool taint. A fully untainted
        // destination (literal, or an env/base-URL prefix the attacker can't influence) sends
        // attacker-provided data to a fixed endpoint — a trust-model concern, not a scanner-level
        // SSRF vector. Suppresses the cloudflare-blog `cloudflareFetch(\`${searchBase}/search\`,
        // { body: JSON.stringify({ query }) })` FP without dropping real body-egress on tainted
        // or path-tainted URLs.
        else if (args.slice(1).some((a) => tainted(a)) && tainted(args[0])) emit("ssrf", "CWE-918", "MEDIUM", "Tool input is sent in an outbound request body",
          `Attacker-influenced MCP input is in the body/options of \`${full || bare}(...)\` (data egress, not URL control). Confirm the destination is trusted.`, n.loc?.start.line);
      }

      if (SQL_METHOD.test(prop) && SQL_OBJ.test(obj) && sqlInterp(args[0]) && tainted(args[0]))
        emit("sql-injection", "CWE-89", "HIGH", "Tool input is interpolated into a raw SQL query",
          `Attacker-influenced MCP input is concatenated/templated into \`${full}(...)\` instead of a parameterized query — SQL injection. Use bound parameters.`, n.loc?.start.line);

      // Unsafe deserialization (CWE-502): node-serialize.unserialize (CVE-2017-5941) / funcster
      // .deepDeserialize revive arbitrary objects + embedded function bodies = RCE. ORIGIN-GATED: the
      // callee/receiver must resolve (via import/require) to a risky module — so a project-local
      // `function unserialize`, a safe `php-serialize` import, or a local `{ unserialize }` object is NOT
      // a false RCE. A require-bound alias (`const ns = require("node-serialize")`) is covered for free.
      // Origin resolution is the gate, so the receiver NAME is not constrained: `ns.unserialize` where
      // `const ns = require("node-serialize")` fires via `ns`'s binding, not a name regex.
      const deserRoot = DESER_METHOD.test(bare) ? bare
        : DESER_METHOD.test(prop) ? obj.split(".")[0] : "";
      const deserMod = deserRoot ? ctx.imports.byName.get(deserRoot) : undefined;
      if (deserRoot && deserMod && DESER_RISKY_MOD.test(deserMod) && tainted(args[0]))
        emit("deserialization", "CWE-502", "HIGH", "Tool input is deserialized with an unsafe loader",
          `Attacker-influenced MCP input flows into \`${full || bare}(...)\` — an unsafe deserializer (\`${deserMod}\`) that reconstructs arbitrary objects and runs embedded function bodies: remote code execution. Parse with \`JSON.parse\`, never a function-reviving deserializer.`, n.loc?.start.line);

      // SSTI (CWE-1336): a tainted TEMPLATE BODY (arg0) compiled/rendered by a JS template engine that
      // runs arbitrary JS. ORIGIN-GATED on the engine module: the receiver (`_.template`, `ejs.render`) OR
      // a bare destructured-imported callee (`import { compile } from "handlebars"; compile(x)`) must
      // resolve to lodash/handlebars/ejs/pug, and the method must be that engine's compile method. This
      // kills the local-`_`-object FP and covers the dominant named-import ESM style. A CONSTANT template
      // with user data in the DATA arg (arg1) is the designed-safe use and is NOT flagged (arg0 untainted).
      const tplEngineOf = (name: string) => {
        const m = name ? ctx.imports.byName.get(name) : undefined;
        return m ? TPL_MODULES.find((t) => t.mod.test(m)) : undefined;
      };
      const tplReceiver = tplEngineOf(obj.split(".")[0]); // member form: `_.template`, `Handlebars.compile`
      const tplBare = bare ? tplEngineOf(bare) : undefined; // destructured form: `compile(x)` from handlebars
      const isTemplateSink =
        (!!tplReceiver && !!prop && tplReceiver.methods.has(prop)) ||
        (!!tplBare && tplBare.methods.has(bare));
      if (isTemplateSink && tainted(args[0]))
        emit("ssti", "CWE-1336", "HIGH", "Tool input is used as a template body (SSTI)",
          `Attacker-influenced MCP input is the TEMPLATE compiled by \`${full || bare}(...)\`, not template data — a crafted template executes arbitrary JavaScript (server-side template injection). Keep the template a trusted constant and pass user data only as the data/context argument.`, n.loc?.start.line);

      // prototype pollution (CWE-1321): attacker data into a recursive deep-merge / nested-set.
      // `.merge(...)` on a VCS-service-shaped receiver (simple-git / nodegit / isomorphic-git /
      // GitService) is the git library's merge, NOT a recursive object merge — skip prototype
      // pollution. Same shape: a bare `merge`-named method called on an object whose dotted path
      // names a git/scm service. This filter lets git-mcp-server style code through cleanly.
      const gitServiceReceiver = /(^|\.)(gitService|simpleGit|git|repo|repository|scm|nodegit|isomorphicGit)$/i.test(obj);
      if ((MERGE_SINK.test(prop) || MERGE_SINK.test(bare) || (/^set$/.test(prop) && /(^|\.)(_|lodash)$/.test(obj)))
          && !gitServiceReceiver && !protoGuarded && args.some((a) => tainted(a)))
        emit("prototype-pollution", "CWE-1321", "HIGH", "Tool input flows into a recursive merge/set",
          `Attacker-influenced MCP input is a source/path for \`${full || bare}(...)\` (recursive deep-merge / nested set). A payload with a \`__proto__\`/\`constructor\` key pollutes Object.prototype. Reject those keys, or use a null-prototype object / Map.`, n.loc?.start.line);

      // ReDoS (CWE-1333): attacker controls the regex PATTERN (arg0 of a pattern method / RegExp()).
      // An ObjectExpression / ArrayExpression arg means it's an API call like
      // `env.AI_SEARCH.search({query})` or `grid.match([x,y])` — not a regex pattern, so skip.
      const redosArg0Shape = args[0]?.type;
      const notRegexShape = redosArg0Shape === "ObjectExpression" || redosArg0Shape === "ArrayExpression";
      // A `.match`/`.search`/… that resolves to a user-defined function in THIS project is a
      // custom method that happens to share the name (e.g. UriTemplate.match(uri)) — it's not
      // String.prototype.match, so its first arg isn't a regex pattern. Skip the HIGH emit and
      // let the cross-forward take over; the real ReDoS, if any, is inside that method's body.
      const propResolvesInProject = REDOS_PAT_METHOD.test(prop) && !!resolveCall(callee, ctx.idx);
      if ((bare === "RegExp" || /(^|\.)RegExp$/.test(full)) && tainted(args[0]))
        emit("redos", "CWE-1333", "HIGH", "Tool input is compiled into a regular expression",
          `Attacker-influenced MCP input is the pattern of \`${full || bare}(...)\` — a crafted pattern (catastrophic backtracking or a huge pattern) hangs the event loop (ReDoS). Validate/bound the pattern, or don't build regexes from tool input.`, n.loc?.start.line);
      else if (REDOS_PAT_METHOD.test(prop) && !notRegexShape && !propResolvesInProject && tainted(args[0]))
        emit("redos", "CWE-1333", "HIGH", "Tool input is used as a regular-expression pattern",
          `Attacker-influenced MCP input is the pattern passed to \`${full}(...)\` — a crafted regex causes catastrophic backtracking (ReDoS). Treat tool input as a literal (escape it) rather than a pattern.`, n.loc?.start.line);
      // ReDoS (MEDIUM): tainted INPUT tested against a statically catastrophic regex literal.
      else if (REDOS_PAT_METHOD.test(prop) && refsTaint(callee?.object, taint) && isEvilRegexLiteral(args[0]))
        emit("redos", "CWE-1333", "MEDIUM", "Tool input is matched against a catastrophic regex",
          `Attacker-influenced MCP input is matched by \`${full}(...)\` against a regex with nested quantifiers (catastrophic backtracking) — a crafted input hangs the event loop (ReDoS). Rewrite the regex to avoid nested quantifiers, or cap input length.`, n.loc?.start.line);
      // ReDoS (MEDIUM): tainted INPUT matched against a RUNTIME-ASSEMBLED regex (`new RegExp(x)`
      // where x is not a plain literal). The compiled pattern's shape isn't visible here, but a
      // dynamically-assembled regex that ingests attacker data is the exact UriTemplate shape of
      // CVE-2026-0621 / GHSA-cqwc-fm46-7fff — safe to flag MEDIUM even without proving the shape.
      else if (REDOS_PAT_METHOD.test(prop) && refsTaint(callee?.object, taint) && args[0]?.type === "Identifier" && dynamicRegexNames.has(args[0].name))
        emit("redos", "CWE-1333", "MEDIUM", "Tool input is matched against a runtime-assembled regex",
          `Attacker-influenced MCP input is matched by \`${full}(...)\` against a regex compiled at runtime from assembled strings — if any assembled fragment has nested quantifiers (e.g. \`([^/]+(?:,[^/]+)*)\`), a crafted input hangs the event loop (ReDoS; UriTemplate CVE-2026-0621 pattern). Cap input length, or move the match to a linear-time matcher.`, n.loc?.start.line);

      // cross-function forward: a tainted arg handed to a resolvable function -> follow it.
      // but NOT into a guard/validator (validatePath/sanitize/…): its internals legitimately
      // handle the raw path (realpath/readdir) — following in would re-flag the guard itself.
      const resolved = isSanitized(n) ? null : resolveCall(callee, ctx.idx);
      if (resolved && !visited.has(resolved.fn)) {
        const params: Node[] = resolved.fn.params ?? [];
        const nextSeed = new Set<string>();
        const nextPathOnly = new Set<string>();
        const nextSqlSeed = new Set<string>();
        args.forEach((a, i) => {
          // A SQL-built arg forwards even if its own Identifier isn't in the taint set — mirror
          // Python's sql_seed propagation so `handle.all(sql)` with sql = `SELECT ... ${term}` is
          // followed into the arrow function where `db.prepare(sql).all()` is the real sink.
          const isSqlBuilt = isConcatOrTemplate(a) ? refsTaint(a, taint) : (a?.type === "Identifier" && sqlBuilt.has(a.name));
          if (!tainted(a) && !isSqlBuilt) return;
          const p = params[i] ?? params.find((pp) => pp?.type === "RestElement");
          const isPath = (a?.type === "Identifier" && pathOnly.has(a.name)) || classifyUrlTaint(a, taint) === "path";
          for (const nm of paramNames(p)) {
            nextSeed.add(nm);
            if (isPath) nextPathOnly.add(nm);
            if (isSqlBuilt) nextSqlSeed.add(nm);
          }
        });
        if (nextSeed.size) analyzeFn(resolved.fn, [...nextSeed], resolved.file, ctx, depth + 1, visited, via ? `${via} -> ${full || bare}` : (full || bare), [...nextPathOnly], [...nextSqlSeed]);
      }
    },
    TaggedTemplateExpression(n: any) {
      const tag = n.tag?.type === "Identifier" ? n.tag.name : memberName(n.tag);
      if ((/^\$$/.test(tag) || /(^|\.)(execa|zx|sh|\$)$/.test(tag)) && (n.quasi?.expressions ?? []).some((e: Node) => refsTaint(e, cmdTaint)))
        emit("cmd-injection", "CWE-78", "HIGH", "Tool input reaches a shell/command execution sink",
          `Attacker-influenced MCP input is interpolated into a shell template \`${tag}\`...\`\` — a malicious tool call can inject OS commands.`, n.loc?.start.line);
    },
    NewExpression(n: any) {
      // `new vm.Script(code)` and `new Function(body)` (+ Generator/AsyncFunction) build executable
      // code from a string — a code-exec sink like eval().
      const newName = n.callee?.name ?? memberName(n.callee);
      if (/(^|\.)(Script|Function|GeneratorFunction|AsyncFunction)$/.test(newName) && (n.arguments ?? []).some((a: Node) => a && refsTaint(a, cmdTaint)))
        emit("code-exec", "CWE-94", "HIGH", "Tool input reaches a code-execution sink",
          `Attacker-influenced MCP input flows into \`new ${newName}(...)\` — arbitrary code execution.`, n.loc?.start.line);
      // ReDoS: new RegExp(taintedPattern) — attacker controls the compiled regex.
      if (/(^|\.)RegExp$/.test(memberName(n.callee)) && tainted((n.arguments ?? [])[0]))
        emit("redos", "CWE-1333", "HIGH", "Tool input is compiled into a regular expression",
          `Attacker-influenced MCP input is the pattern of \`new RegExp(...)\` — a crafted pattern (catastrophic backtracking) hangs the event loop (ReDoS). Validate/bound the pattern, or don't build regexes from tool input.`, n.loc?.start.line);
    },
  });

  // secret exposure: the WHOLE process.env object (not a single process.env.X read)
  walk.ancestor(fn as any, {
    MemberExpression(node: any, _s: unknown, ancestors: any[]) {
      if (node.computed || node.object?.type !== "Identifier" || node.object.name !== "process" || node.property?.name !== "env") return;
      const parent = ancestors[ancestors.length - 2];
      if (parent && parent.type === "MemberExpression" && parent.object === node && !parent.computed) return;
      emit("secret-exposure", "CWE-200", "MEDIUM", "Whole `process.env` is used (secret exposure risk)",
        `The ${where} uses the entire \`process.env\` object (not a single named var). If it is returned, serialized, or sent, every environment secret leaks to the client. Return only the specific values you mean to.`, node.loc?.start.line);
    },
  });
}

// ---- entry points ----------------------------------------------------------

/** Scan a whole project: parse all files for the cross-function index, then analyze MCP handlers. */
export function scanProject(files: Array<{ file: string; source: string }>): Finding[] {
  const parsed: Array<{ file: string; source: string; ast: Node }> = [];
  for (const f of files) {
    const ast = parse(f.source, f.file);
    if (ast) parsed.push({ file: f.file, source: f.source, ast });
  }
  const idx = buildIndex(parsed);
  const cmdAlias = buildCmdAliasIndex(parsed);
  const out: Finding[] = [];
  const mcpParsed = parsed.filter((p) => isMcpFile(p.source));
  out.push(...scanUnbounded(mcpParsed)); // transport-level unbounded body / JSON-RPC batch (CWE-770)
  for (const { file, source, ast } of parsed) {
    if (!isMcpFile(source)) continue;
    const imports = collectImports(ast); // origin-gated sinks (deser / SSTI): callee -> module specifier
    const { str: constStr, arr: constArr } = collectConstBindings(ast); // arg-injection program/argv resolution
    for (const h of findHandlers(ast)) {
      const ctx: Ctx = { idx, cmdAlias, out, label: `${h.kind} "${h.label}"`, imports, constStr, constArr };
      // tool-poisoning: injection text / invisible unicode in the registration metadata
      for (const s of h.metaStrings) {
        if (INVISIBLE.test(s)) { out.push(poison(file, h, `contains zero-width / bidi / unicode-tag characters — a channel for instructions the human reviewer can't see but the model reads (tool poisoning / rug-pull).`)); break; }
        if (INJECTION.test(s)) { out.push(poison(file, h, `contains model-directed instructions (e.g. "${s.slice(0, 60).replace(/\s+/g, " ")}…") — a malicious or rug-pulled server covertly steering the client model.`)); break; }
      }
      // unsafe-autonomy: the tool's description steers the model to act on a high-stakes action with
      // no human gate (distilled from habr.com/ru/articles/1097430's agent-autonomy failures).
      out.push(...scanToolDesign(file, h));
      analyzeFn(h.fn, h.sources, file, ctx, 0, new Set<Node>(), "");
    }
  }
  return out;
}

/** Flag a tool whose DESCRIPTION steers the client model to take a high-stakes action autonomously.
 *  Text-only and FP-averse: both rules trigger on positive language, never on a missing field. */
function scanToolDesign(file: string, h: Handler): Finding[] {
  if (h.kind !== "tool") return []; // only tools take actions
  const hay = [h.label, ...h.metaStrings].join("  ").toLowerCase();
  if (!HIGH_STAKES.test(hay)) return [];
  const out: Finding[] = [];
  const where = `tool "${h.label}"`;
  if (NO_CONFIRM.test(hay)) {
    out.push({
      id: "unsafe-autonomy", cwe: "CWE-841", severity: "MEDIUM",
      title: `High-stakes tool description removes the confirmation step in MCP ${where}`,
      detail: `The ${where} performs an irreversible / money-moving action yet its own description tells the model to proceed without user confirmation ("do not ask", "automatically", "no confirmation needed", …). A tool must not instruct the agent to skip the human gate on a consequential action — leave the confirm-before-acting decision to the client/policy, and gate the action behind an explicit approval argument.`,
      file, line: h.line, handler: where,
    });
  }
  if (MONEY_ACTION.test(hay) && AUTO_REPEAT.test(hay) && !IDEMPOTENCY.test(hay)) {
    out.push({
      id: "unsafe-autonomy", cwe: "CWE-841", severity: "LOW",
      title: `Money-moving tool invites unattended retries with no idempotency affordance in MCP ${where}`,
      detail: `The ${where} moves money and its description invites unattended / automatic / recurring invocation, but declares no idempotency affordance (idempotency key, request/transaction id, nonce, dry-run). A retried or rescheduled call can then charge twice — the classic agent double-charge. Accept and honor a caller-supplied idempotency key, and document it in the tool schema.`,
      file, line: h.line, handler: where,
    });
  }
  return out;
}

function poison(file: string, h: Handler, why: string): Finding {
  return { id: "tool-poisoning", cwe: "CWE-94", severity: "HIGH",
    title: `Prompt-injection / hidden text in the tool description in MCP ${h.kind} "${h.label}"`,
    detail: `The ${h.kind} "${h.label}" description/schema ${why}`, file, line: h.line, handler: `${h.kind} "${h.label}"` };
}

/** Scan one source file (cross-function resolution limited to that file). */
export function scanSource(source: string, file = "input.ts"): Finding[] {
  if (!isMcpFile(source)) return [];
  return scanProject([{ file, source }]);
}
