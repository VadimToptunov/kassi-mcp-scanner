// Identify AI tool/resource/prompt handlers and the parameter(s) that carry ATTACKER-INFLUENCED
// input. Covers MCP servers (@modelcontextprotocol/sdk) and, more broadly, agent frameworks whose
// tool arguments are model/client-controlled (LangChain, LlamaIndex). The handler's input parameter
// is the taint SOURCE — an attacker steers it via prompt injection or a malicious client.
// We only scan files that import one of those frameworks, so a stray `.tool(...)` elsewhere is safe.

import { type Node, lastFnArg, memberName } from "./analyze.js";
import * as walk from "acorn-walk";

export type HandlerKind = "tool" | "resource" | "prompt" | "request";

export interface Handler {
  kind: HandlerKind;
  fn: Node; // the handler function
  sources: string[]; // local identifier names bound to attacker-controlled input
  label: string; // tool/resource name (if a string literal) for the finding
  metaStrings: string[]; // string literals in the registration (name/description/schema docs) — for tool-poisoning
  line?: number;
}

/** A class tool: `class XTool extends ToolBase { async execute(args) {…} }`. Many MCP servers (e.g.
 *  the MongoDB MCP server via `@mongodb-js/mcp-core`, CrewAI-style wrappers) register tools by
 *  subclassing a base and overriding an execute-like method instead of calling `server.tool(...)`.
 *  The execute method's first param carries the model/client-controlled tool args = the taint source. */
const EXECUTE_METHOD = /^(execute|_run|run|invoke|call|handle|handler|perform|_execute|runTool)$/;

/** Only scan AI tool servers: the file must pull in a known framework, import from an `*mcp*` module,
 *  declare a class-based tool (subclass of a `*Tool`/`*ToolBase` base with an execute-like method),
 *  OR hand-roll an MCP server over JSON-RPC 2.0 (the healthcare/documents pattern from the 2026-11-16
 *  Anthropic sweep — no SDK import, protocol methods spoken directly over stdio). */
export function isMcpFile(source: string): boolean {
  if (/@modelcontextprotocol\/sdk|\bMcpServer\b|\bCallToolRequestSchema\b|\bReadResourceRequestSchema\b|@langchain\/|\bDynamic(Structured)?Tool\b|from\s+["']llamaindex["']|\bFunctionTool\b|\bfastmcp\b|from\s+["']ai["']|@ai-sdk\/|\blanggraph\b/i.test(source)) return true;
  // an import whose module specifier contains "mcp" (@mongodb-js/mcp-core, mcp-core, @foo/mcp-server, …)
  if (/\b(?:import|require)\b[^;\n]*["'][^"']*mcp[^"']*["']/i.test(source)) return true;
  // a class-based tool: `class … extends …Tool(Base)` AND an execute-like method in the same file
  if (/\bclass\s+\w+[^{]*\bextends\s+[\w.]*Tool(?:Base)?\b/.test(source) &&
      /\b(?:execute|_run|invoke|handler|_execute|runTool)\s*\(/.test(source)) return true;
  // Hand-rolled MCP transport: file speaks the JSON-RPC 2.0 MCP protocol directly.
  // Signal = JSON-RPC 2.0 shape (quoted field name OR a JS object literal key) + at least one
  // MCP-specific method string. The method strings `tools/call`, `tools/list`, `resources/list`,
  // etc. are MCP-specific enough that a non-MCP file almost never contains them.
  if (/(?:["']jsonrpc["']|\bjsonrpc\b)\s*:\s*["']2\.0["']/.test(source) &&
      /["'](?:tools\/(?:call|list)|resources\/(?:list|read|templates\/list)|prompts\/(?:list|get))["']/.test(source)) return true;
  // Hand-rolled MCP tool-definition builder: a `tool({ name: "...", ... })` call whose first
  // key is `name` with a string-literal value, followed by `description`/`title`/`inputSchema`/
  // `properties`. The `{` must open immediately after `tool(` so a `tool()` mention inside a
  // code comment does not match. Catches schema files that register tools without the SDK.
  if (/\btool\s*\(\s*\{\s*name\s*:\s*["'][\w-]+["']\s*,\s*(?:title|description|inputSchema|properties)\s*:/.test(source)) return true;
  // Hand-rolled MCP dispatcher host: a `const HANDLERS = { ... }` (or similar dispatcher-named
  // dict) wired into a hand-rolled transport via `serve({ handlers: HANDLERS, ... })` or
  // `runOnce({ ..., handlers: HANDLERS }, ...)`. The pair signal is specific: a HANDLERS dict
  // alone shows up in Express, Koa, worker handlers, etc., so it must appear with an identifier
  // passed as the `handlers:` key of some call-site object literal. (Sibling file gated separately
  // via the jsonrpc/method/tool-DSL rules.)
  if (/\b(?:const|let|var)\s+(?:HANDLERS|TOOL_HANDLERS|handlers)\s*=\s*\{/.test(source) &&
      /\bhandlers\s*:\s*(?:HANDLERS|TOOL_HANDLERS|handlers)\b/.test(source)) return true;
  return false;
}

// request schemas whose handler receives attacker input worth tainting
const INPUT_SCHEMA = /^(CallTool|ReadResource|GetPrompt|Complete)RequestSchema$/;

/** Local names bound by a handler parameter (Identifier, or destructured ObjectPattern w/ rename). */
export function paramNames(param: Node | undefined): string[] {
  if (!param) return [];
  if (param.type === "AssignmentPattern") return paramNames(param.left); // default value
  if (param.type === "Identifier") return [param.name];
  if (param.type === "ObjectPattern") {
    const out: string[] = [];
    for (const p of param.properties ?? []) {
      const v = p.value ?? p.argument; // RestElement uses .argument
      if (v?.type === "Identifier") out.push(v.name);
      else out.push(...paramNames(v));
    }
    return out;
  }
  if (param.type === "RestElement") return paramNames(param.argument);
  return [];
}

function labelOf(args: Node[]): string {
  const a = args[0];
  return a?.type === "Literal" && typeof a.value === "string" ? a.value : "(dynamic)";
}

/** All string literals inside the given nodes (registration metadata: name, description, schema docs). */
function stringsIn(nodes: Node[]): string[] {
  const out: string[] = [];
  for (const n of nodes) {
    if (!n) continue;
    walk.simple(n as any, {
      Literal(x: any) { if (typeof x.value === "string" && x.value.length > 1) out.push(x.value); },
      TemplateLiteral(x: any) { for (const q of x.quasis ?? []) { const v = q.value?.cooked ?? q.value?.raw; if (v) out.push(v); } },
    });
  }
  return out;
}

/** Register a class-based tool handler: a class extending a `*Tool`/`*ToolBase` base, whose
 *  execute-like method takes the tool args as its first param. */
function classTool(node: Node, out: Handler[]): void {
  const sup = node.superClass;
  const supName = sup?.type === "Identifier" ? sup.name : memberName(sup);
  if (!supName || !/(?:^|\.)\w*Tool(?:Base)?$/.test(supName)) return;
  const members: Node[] = node.body?.body ?? [];
  const method = members.find((m) => m?.type === "MethodDefinition" && !m.computed && m.kind !== "constructor" &&
    EXECUTE_METHOD.test(m.key?.name ?? "") && (m.value?.type === "FunctionExpression" || m.value?.type === "ArrowFunctionExpression"));
  if (!method) return;
  const fn = method.value;
  let label = node.id?.name ?? "(class tool)";
  const metaStrings: string[] = [];
  for (const m of members) {
    if (m?.type !== "PropertyDefinition" || m.computed) continue;
    const k = m.key?.name ?? m.key?.value;
    if ((k === "name" || k === "toolName") && m.value?.type === "Literal" && typeof m.value.value === "string") label = m.value.value;
    if ((k === "name" || k === "toolName" || k === "description" || k === "title" || k === "annotations") && m.value) metaStrings.push(...stringsIn([m.value]));
  }
  out.push({ kind: "tool", fn, sources: paramNames(fn.params?.[0]), label, metaStrings, line: (method.loc ?? node.loc)?.start.line });
}

/** Find every handler and the tainted source names + registration metadata strings in it. */
export function findHandlers(ast: Node): Handler[] {
  const out: Handler[] = [];
  const nonFnArgs = (args: Node[], fn: Node | undefined) => args.filter((a) => a !== fn);

  walk.simple(ast as any, {
    CallExpression(n: any) {
      const callee = n.callee;
      const args: Node[] = n.arguments ?? [];
      const fn = lastFnArg(args);

      // tool(...) as a bare call: LangChain `tool(func, cfg)` (func first) OR Vercel AI SDK
      // `tool({ description, parameters, execute })` (execute is the handler, args = LLM input).
      if (callee?.type === "Identifier" && callee.name === "tool") {
        const f = args.find((a) => a?.type === "ArrowFunctionExpression" || a?.type === "FunctionExpression");
        if (f) { out.push({ kind: "tool", fn: f, sources: paramNames(f.params?.[0]), label: labelOf(args), metaStrings: stringsIn(nonFnArgs(args, f)), line: n.loc?.start.line }); return; }
        const cfg = args.find((a) => a?.type === "ObjectExpression");
        const ex = cfg?.properties?.find((p: Node) => (p.key?.name ?? p.key?.value) === "execute" && (p.value?.type === "ArrowFunctionExpression" || p.value?.type === "FunctionExpression"));
        if (ex) out.push({ kind: "tool", fn: ex.value, sources: paramNames(ex.value.params?.[0]), label: labelOf(args), metaStrings: stringsIn([cfg]), line: n.loc?.start.line });
        return;
      }

      if (callee?.type !== "MemberExpression" || callee.computed) return;
      const prop = callee.property?.name ?? "";

      // FastMCP (TS): `server.addTool({ name, description, parameters, execute })`. The handler is the
      // `execute` (or `run`) object property; its first param is the LLM/tool input (taint source).
      if (prop === "addTool" || prop === "addResource" || prop === "addPrompt") {
        const cfg = args.find((a) => a?.type === "ObjectExpression");
        const ex = cfg?.properties?.find((p: Node) =>
          /^(execute|run|handler|load)$/.test(p.key?.name ?? p.key?.value ?? "") &&
          (p.value?.type === "ArrowFunctionExpression" || p.value?.type === "FunctionExpression"));
        if (ex) {
          const nameProp = cfg.properties?.find((p: Node) => (p.key?.name ?? p.key?.value) === "name");
          const label = nameProp?.value?.type === "Literal" && typeof nameProp.value.value === "string" ? nameProp.value.value : "(dynamic)";
          const kind = prop === "addPrompt" ? "prompt" : prop === "addResource" ? "resource" : "tool";
          out.push({ kind, fn: ex.value, sources: paramNames(ex.value.params?.[0]), label, metaStrings: stringsIn([cfg]), line: n.loc?.start.line });
        }
        return;
      }

      if (/^(tool|registerTool|prompt|registerPrompt)$/.test(prop)) {
        if (!fn) return;
        out.push({ kind: prop.includes("rompt") ? "prompt" : "tool", fn, sources: paramNames(fn.params?.[0]), label: labelOf(args), metaStrings: stringsIn(nonFnArgs(args, fn)), line: n.loc?.start.line });
        return;
      }
      if (/^(resource|registerResource)$/.test(prop)) {
        if (!fn) return;
        const sources = [...paramNames(fn.params?.[0]), ...paramNames(fn.params?.[1])];
        out.push({ kind: "resource", fn, sources, label: labelOf(args), metaStrings: stringsIn(nonFnArgs(args, fn)), line: n.loc?.start.line });
        return;
      }
      if (prop === "setRequestHandler") {
        const schema = memberName(args[0]) || (args[0]?.type === "Identifier" ? args[0].name : "");
        if (!INPUT_SCHEMA.test(schema.replace(/^.*\./, ""))) return;
        if (!fn) return;
        out.push({ kind: "request", fn, sources: paramNames(fn.params?.[0]), label: schema, metaStrings: [], line: n.loc?.start.line });
      }
    },
    // Subclass tools: `class XTool extends ToolBase { async execute({a,b}) {…} }`. The execute-like
    // method's first param is the model/client-controlled tool args (taint source).
    ClassDeclaration(n: any) { classTool(n, out); },
    ClassExpression(n: any) { classTool(n, out); },
    // LangChain/LlamaIndex class tools: new DynamicStructuredTool({ func, name, description, schema })
    NewExpression(n: any) {
      const name = n.callee?.type === "Identifier" ? n.callee.name : memberName(n.callee);
      if (!/(^|\.)(DynamicStructuredTool|DynamicTool|FunctionTool)$/.test(name)) return;
      const cfg = (n.arguments ?? []).find((a: Node) => a?.type === "ObjectExpression");
      if (!cfg) return;
      let fn: Node | undefined;
      for (const p of cfg.properties ?? []) {
        const k = p.key?.name ?? p.key?.value;
        if ((k === "func" || k === "function" || k === "fn") && (p.value?.type === "ArrowFunctionExpression" || p.value?.type === "FunctionExpression")) fn = p.value;
      }
      if (!fn) return;
      out.push({ kind: "tool", fn, sources: paramNames(fn.params?.[0]), label: "(DynamicTool)", metaStrings: stringsIn([cfg]), line: n.loc?.start.line });
    },
    // Hand-rolled MCP dispatch dict: `const HANDLERS = { toolName: (a) => ..., tool2: async (a) => ... }`.
    // Recognised when the variable name matches the handler idiom AND the init is an ObjectExpression
    // whose values are MOSTLY arrow/function expressions. Each entry becomes a tool handler whose
    // first arg is the model/client-controlled tool input (taint source). The pattern was observed in
    // the 2026-11-16 Anthropic vertical sweep (`anthropics/healthcare/.../documents/src/index.mjs`)
    // where the whole tool surface is dispatched off a `HANDLERS` dict wired into a hand-rolled
    // JSON-RPC 2.0 transport via `serve({ handlers: HANDLERS, ... })`.
    VariableDeclarator(n: any) {
      const name = n.id?.type === "Identifier" ? n.id.name : "";
      if (!/^(HANDLERS|handlers|TOOL_HANDLERS|dispatcher|dispatch|TOOLS?)$/i.test(name)) return;
      const init = n.init;
      if (init?.type !== "ObjectExpression") return;
      const props: Node[] = init.properties ?? [];
      const fnProps = props.filter((p) =>
        (p.type === "Property") && !p.computed &&
        (p.value?.type === "ArrowFunctionExpression" || p.value?.type === "FunctionExpression"));
      if (fnProps.length < 2) return; // need a real dispatcher shape, not just a one-off
      for (const p of fnProps) {
        const label = typeof (p.key?.value ?? p.key?.name) === "string" ? String(p.key.value ?? p.key.name) : "(dynamic)";
        out.push({
          kind: "tool", fn: p.value,
          sources: paramNames(p.value.params?.[0]),
          label, metaStrings: [], line: (p.loc ?? n.loc)?.start.line,
        });
      }
    },
  });
  return out;
}
