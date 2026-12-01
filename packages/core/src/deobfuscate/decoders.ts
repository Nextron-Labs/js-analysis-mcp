// Generic decoder-call inlining (for string decoders webcrack does not recognise, e.g. JS-Confuser).
//
// 1. Find program-level functions called many times with literal-only arguments (`XoM8TPS(0x10)` ×1557).
// 2. Cut a *slice* of the program: the top-level statements that declare or assign the decoder, plus (transitively)
//    the statements declaring or assigning what those reference. Consumers (statements calling the decoder that are
//    not needed to define it) and top-level `return`s are left out. Slices are taken from the ORIGINAL text, so
//    self-integrity checks that hash a function's source still pass.
// 3. Purity gate (stop-after-capture policy): the slice may run only if every free identifier is a safe builtin, or a
//    name used inside a `with` block that the slice itself defines as a property (JS-Confuser's scope objects).
//    Host APIs are refused even inside `with`.
// 4. Evaluate all distinct calls in the isolate (createSandboxEval: no host APIs at all) and splice primitive results
//    back into the code as literals. Repeat while new candidates appear (decoder results feeding other decoders).
import { parse } from '@babel/parser';
import traverseModule from '@babel/traverse';
import type { Binding, NodePath, Scope } from '@babel/traverse';
import * as t from '@babel/types';
import { isSafeToParse } from '../oxc-safe.ts';
import { PURE_GLOBALS } from '../sandbox/purity.ts';
import type { SandboxEval } from '../types.ts';

type TraverseFn = typeof traverseModule.default;
const traverse: TraverseFn =
  (traverseModule as unknown as { default?: TraverseFn }).default ?? (traverseModule as unknown as TraverseFn);

/** Never allowed in a slice, not even as a `with`-scope property name. */
const HOST_NAMES = new Set([
  'require', 'process', 'global', 'globalThis', 'module', 'exports', 'Buffer', 'WScript', 'WSH', 'ActiveXObject',
  'GetObject', 'fetch', 'XMLHttpRequest', 'eval', 'Function', 'setTimeout', 'setInterval', 'setImmediate', 'queueMicrotask',
  'document', 'window', 'self', 'navigator', 'location', 'importScripts', 'Worker', 'WebSocket', 'Date', 'Proxy', 'Reflect',
  '__dirname', '__filename', 'console',
]);

export interface DecoderReport {
  name: string;
  calls: number; // call sites with literal arguments
  distinct: number; // distinct argument lists evaluated
  inlined: number; // call sites replaced
  statements: number; // top-level statements in the slice
  reason: string;
}

export interface DecoderInlineResult {
  code: string;
  changed: boolean;
  rounds: number;
  decoders: DecoderReport[];
  ms: number;
  error?: string;
}

export interface DecoderInlineOptions {
  /** Minimum literal-argument call sites for a function to count as a decoder (default 1). */
  minCalls?: number;
  /** Parameter names when `code` is a Function body (they are declared, with undefined values). */
  params?: string[];
  /** Max slice size in characters (default 2 MB). */
  maxSliceChars?: number;
  /** Max rounds (default 3). */
  maxRounds?: number;
}

interface CallSite {
  start: number;
  end: number;
  args: string; // source text of the literal arguments, used as the dedupe key and in the evaluation script
}

type Literalish = t.NumericLiteral | t.StringLiteral | t.BooleanLiteral | t.NullLiteral;

function literalArgText(code: string, node: t.Node): string | null {
  if (node.type === 'NumericLiteral' || node.type === 'StringLiteral' || node.type === 'BooleanLiteral' || node.type === 'NullLiteral') {
    return code.slice((node as Literalish).start!, (node as Literalish).end!);
  }
  if (node.type === 'UnaryExpression' && (node.operator === '-' || node.operator === '+') && node.argument.type === 'NumericLiteral') {
    return code.slice(node.start!, node.end!);
  }
  return null;
}

/** Primitive -> JS literal source (null for non-primitives). */
export function formatLiteral(v: unknown): string | null {
  if (typeof v === 'string') return JSON.stringify(v).replace(/\u2028/g, '\\u2028').replace(/\u2029/g, '\\u2029');
  if (typeof v === 'number') {
    if (Number.isNaN(v)) return 'NaN';
    if (!Number.isFinite(v)) return v > 0 ? 'Infinity' : '(-Infinity)';
    if (Object.is(v, -0)) return '(-0)';
    return v < 0 ? `(${v})` : String(v);
  }
  if (typeof v === 'boolean') return String(v);
  if (v === null) return 'null';
  if (v === undefined) return 'void 0';
  return null;
}

/** Index of the top-level statement containing `pos`, by binary search over statement ranges. */
function stmtIndexFinder(body: t.Statement[]): (pos: number) => number {
  return (pos: number) => {
    let lo = 0;
    let hi = body.length - 1;
    while (lo <= hi) {
      const mid = (lo + hi) >> 1;
      const s = body[mid]!;
      if (pos < s.start!) hi = mid - 1;
      else if (pos >= s.end!) lo = mid + 1;
      else return mid;
    }
    return -1;
  };
}

interface Analysis {
  body: t.Statement[];
  programScope: Scope;
  candidates: Map<string, CallSite[]>;
}

function analyse(code: string, minCalls: number): Analysis | null {
  let ast: ReturnType<typeof parse>;
  try {
    ast = parse(code, { sourceType: 'script', errorRecovery: true, allowReturnOutsideFunction: true, allowAwaitOutsideFunction: true });
  } catch {
    return null;
  }
  let programScope: Scope | undefined;
  const sites = new Map<string, CallSite[]>();
  traverse(ast, {
    Program(path: NodePath<t.Program>) {
      programScope = path.scope;
    },
    CallExpression(path: NodePath<t.CallExpression>) {
      const { callee, arguments: args } = path.node;
      if (callee.type !== 'Identifier' || args.length === 0 || args.length > 4) return;
      const binding = path.scope.getBinding(callee.name);
      if (!binding || binding.scope !== programScope) return;
      const texts: string[] = [];
      for (const a of args) {
        const txt = literalArgText(code, a);
        if (txt === null) return;
        texts.push(txt);
      }
      const list = sites.get(callee.name) ?? [];
      list.push({ start: path.node.start!, end: path.node.end!, args: texts.join(',') });
      sites.set(callee.name, list);
    },
  });
  if (!programScope) return null;
  // At most 100 candidates per round (cost on large samples), most-called first.
  const candidates = new Map([...sites].filter(([, s]) => s.length >= minCalls).sort((a, b) => b[1].length - a[1].length).slice(0, 100));
  return { body: ast.program.body, programScope, candidates };
}

/** Top-level statement indices needed to define `name`. */
function computeSlice(a: Analysis, name: string): { indices: number[]; reason?: string } {
  const at = stmtIndexFinder(a.body);
  const bindings = a.programScope.bindings as Record<string, Binding>;
  const defining = (b: Binding): number[] => [
    at(b.identifier.start!),
    ...b.constantViolations.map((p) => at(p.node.start!)),
  ].filter((i) => i >= 0);

  const decoder = bindings[name];
  if (!decoder) return { indices: [], reason: 'no binding' };
  const consumers = new Set(decoder.referencePaths.map((p) => at(p.node.start!)));
  const required = new Set(defining(decoder)); // always included, even if they also call the decoder
  const slice = new Set<number>(required);
  const queue = [...slice];
  // Reverse index: statement -> program-level names referenced in it.
  const refsByStmt = new Map<number, Set<string>>();
  for (const [n, b] of Object.entries(bindings)) {
    for (const r of b.referencePaths) {
      const i = at(r.node.start!);
      if (i < 0) continue;
      let s = refsByStmt.get(i);
      if (!s) refsByStmt.set(i, (s = new Set()));
      s.add(n);
    }
  }
  while (queue.length) {
    const i = queue.pop()!;
    for (const n of refsByStmt.get(i) ?? []) {
      const b = bindings[n];
      if (!b) continue;
      for (const j of defining(b)) {
        if (slice.has(j)) continue;
        if (consumers.has(j) && !required.has(j)) continue; // a consumer, not part of the definition
        slice.add(j);
        queue.push(j);
      }
    }
  }
  const indices = [...slice].filter((i) => a.body[i]!.type !== 'ReturnStatement').sort((x, y) => x - y);
  return { indices };
}

/** Free identifiers of the slice that make it impure (empty = allowed to run). */
export function slicePurity(sliceCode: string, params: string[] = []): string[] {
  return impureNames(sliceCode, params.filter((p) => /^[A-Za-z_$][\w$]*$/.test(p)));
}

function impureNames(sliceCode: string, params: string[]): string[] {
  let ast: ReturnType<typeof parse>;
  try {
    ast = parse(`(function(${params.join(',')}){${sliceCode}\n})`, { sourceType: 'script', errorRecovery: true });
  } catch (e) {
    return [`<parse error: ${(e as Error).message.slice(0, 80)}>`];
  }
  if (ast.errors?.length) return [`<parse error: ${String(ast.errors[0]?.message).slice(0, 80)}>`];
  const props = new Set<string>();
  const free = new Map<string, { inWith: boolean; outsideWith: boolean }>();
  traverse(ast, {
    MemberExpression(p: NodePath<t.MemberExpression>) {
      const pr = p.node.property;
      if (!p.node.computed && pr.type === 'Identifier') props.add(pr.name);
      else if (pr.type === 'StringLiteral') props.add(pr.value);
    },
    ObjectProperty(p: NodePath<t.ObjectProperty>) {
      const k = p.node.key;
      if (k.type === 'Identifier') props.add(k.name);
      else if (k.type === 'StringLiteral') props.add(k.value);
    },
    ObjectMethod(p: NodePath<t.ObjectMethod>) {
      if (p.node.key.type === 'Identifier') props.add(p.node.key.name);
    },
    Identifier(p: NodePath<t.Identifier>) {
      const parent = p.parentPath;
      const isWrite = !!parent && ((parent.isAssignmentExpression() && p.key === 'left') || parent.isUpdateExpression());
      if (!isWrite && !p.isReferencedIdentifier()) return;
      const n = p.node.name;
      if (p.scope.hasBinding(n, true)) return;
      const inWith = !!p.findParent((q) => q.isWithStatement() && p.isDescendant(q.get('body') as NodePath));
      const e = free.get(n) ?? { inWith: false, outsideWith: false };
      if (inWith) e.inWith = true;
      else e.outsideWith = true;
      free.set(n, e);
    },
  });
  const bad: string[] = [];
  for (const [n, e] of free) {
    if (HOST_NAMES.has(n)) bad.push(n);
    else if (PURE_GLOBALS.has(n)) continue;
    else if (e.outsideWith || !props.has(n)) bad.push(n);
  }
  return bad.sort();
}

/** Inline calls of literal-argument decoders. Never throws; failures are reported per decoder. */
export async function inlineDecoderCalls(code: string, sandbox: SandboxEval, opts: DecoderInlineOptions = {}): Promise<DecoderInlineResult> {
  const t0 = performance.now();
  // One literal call is enough: the purity gate and the two-order check make inlining exact constant folding.
  const minCalls = opts.minCalls ?? 1;
  const maxSlice = opts.maxSliceChars ?? 2_000_000;
  const params = (opts.params ?? []).filter((p) => /^[A-Za-z_$][\w$]*$/.test(p));
  const decoders: DecoderReport[] = [];
  const done = new Set<string>(); // decoder names already handled (by name + slice) to avoid re-trying failures
  let current = code;
  let rounds = 0;
  const result = (error?: string): DecoderInlineResult => ({
    code: current, changed: current !== code, rounds, decoders, ms: Math.round(performance.now() - t0), ...(error ? { error } : {}),
  });
  if (!isSafeToParse(code)) return result('input nests too deeply for safe parsing');

  for (; rounds < (opts.maxRounds ?? 3); rounds++) {
    const a = analyse(current, minCalls);
    if (!a) return result(rounds === 0 ? 'parse failed' : undefined);
    const edits: { start: number; end: number; text: string }[] = [];
    for (const [name, sites] of a.candidates) {
      if (done.has(name)) continue;
      done.add(name); // removed again below when the decoder worked, so later rounds can inline new call sites
      const rep: DecoderReport = { name, calls: sites.length, distinct: 0, inlined: 0, statements: 0, reason: '' };
      decoders.push(rep);
      const { indices, reason } = computeSlice(a, name);
      rep.statements = indices.length;
      if (!indices.length) { rep.reason = `no slice (${reason ?? 'definition not at top level'})`; continue; }
      // '\n;\n' so a statement without a trailing semicolon cannot merge with a following one starting with ( or [.
      const stubbed: string[] = [];
      const sliceCode = indices.map((i) => {
        const src = current.slice(a.body[i]!.start!, a.body[i]!.end!);
        const stub = globalAccessorStub(a.body[i]!, src, params, (n) => a.programScope.hasOwnBinding(n));
        if (stub) stubbed.push(stub.match(/(?:function|var) ([\w$]+)/)![1]!);
        return stub ?? src;
      }).join('\n;\n');
      if (sliceCode.length > maxSlice) { rep.reason = `slice too large (${sliceCode.length} chars)`; continue; }
      const bad = impureNames(sliceCode, params);
      if (bad.length) { rep.reason = `not run: slice is impure (free identifiers ${bad.slice(0, 8).join(', ')})`; continue; }

      const distinct = [...new Set(sites.map((s) => s.args))];
      rep.distinct = distinct.length;
      // Evaluate twice, in source order and in reverse order, each in a fresh context. A stateful decoder (rotating
      // table, RC4 state, side-effect cache) gives different answers depending on call order; inlining it after
      // dedupe would put wrong strings into the report, so it is skipped instead.
      const evaluate = async (order: string[]): Promise<Map<string, string | null> | string> => {
        const calls = order.map((args) => `(function(){try{var v=${name}(${args});var y=typeof v;return y==='string'||y==='number'||y==='boolean'||v===null||v===undefined?[v]:0}catch(e){return 0}})()`);
        const script = `(function(${params.join(',')}){\n${sliceCode}\n;return [${calls.join(',\n')}];\n})()`;
        let values: unknown;
        try {
          values = await sandbox(script);
        } catch (e) {
          return `evaluation failed: ${(e as Error).message.slice(0, 200)}`;
        }
        if (!Array.isArray(values) || values.length !== order.length) return 'evaluation returned no result list';
        const m = new Map<string, string | null>();
        order.forEach((args, i) => {
          const v = values[i];
          m.set(args, Array.isArray(v) && v.length === 1 ? formatLiteral(v[0]) : null);
        });
        return m;
      };
      const fwd = await evaluate(distinct);
      if (typeof fwd === 'string') { rep.reason = fwd; continue; }
      const rev = await evaluate([...distinct].reverse());
      if (typeof rev === 'string') { rep.reason = `reverse-order ${rev}`; continue; }
      const differing = distinct.filter((k) => fwd.get(k) !== rev.get(k));
      if (differing.length) { rep.reason = `not inlined: order-dependent results (${differing.length}/${distinct.length} calls differ between call orders)`; continue; }
      const byArgs = new Map<string, string>();
      for (const [k, lit] of fwd) if (lit !== null) byArgs.set(k, lit);
      for (const s of sites) {
        const lit = byArgs.get(s.args);
        if (lit !== undefined) { edits.push({ start: s.start, end: s.end, text: lit }); rep.inlined++; }
      }
      rep.reason = `ran slice of ${indices.length} statement(s); ${byArgs.size}/${distinct.length} distinct calls gave primitives${stubbed.length ? `; get-global helper(s) ${stubbed.join(', ')} replaced by safe builtins` : ''}`;
      if (rep.inlined > 0) done.delete(name);
    }
    if (!edits.length) break;
    // Apply non-overlapping edits from the end (outer calls win over nested ones).
    edits.sort((x, y) => y.start - x.start || y.end - x.end);
    let out = current;
    let floor = Infinity;
    for (const e of edits) {
      if (e.end > floor) continue; // overlaps an already applied (outer) edit
      out = out.slice(0, e.start) + e.text + out.slice(e.end);
      floor = e.start;
    }
    current = out;
  }
  return result();
}

/** Names that only give access to the global object (js-confuser's get-global helper uses exactly these). */
export const GLOBAL_ACCESS = new Set(['globalThis', 'global', 'window', 'self', 'Function']);
/** Stands in for the global object inside the environment: safe builtins only, frozen. */
export const SAFE_GLOBAL = `Object.freeze({${[...PURE_GLOBALS].filter((n) => !['arguments', 'undefined', 'NaN', 'Infinity'].includes(n))
  .map((n) => `${n}: typeof ${n} === "undefined" ? void 0 : ${n}`).join(', ')}})`;

/**
 * js-confuser's get-global helper at program level (`function getGlobal() { ... return globalThis ... }`): its only
 * impurity is reaching the global object. It is never run: the slice gets a stub returning safe builtins instead.
 */
function globalAccessorStub(stmt: t.Statement, src: string, layerParams: string[] = [], isProgram: (n: string) => boolean = () => false): string | null {
  let name: string | null = null;
  if (stmt.type === 'FunctionDeclaration' && stmt.id) name = stmt.id.name;
  else if (stmt.type === 'VariableDeclaration' && stmt.declarations.length === 1 && stmt.declarations[0]!.id.type === 'Identifier' && t.isFunction(stmt.declarations[0]!.init)) name = stmt.declarations[0]!.id.name;
  if (!name || !/return (globalThis|global|window|this|new Function)/.test(src)) return null;
  // With js-confuser's `pack`, one alternative reads the global through the packed Function's parameter.
  // Names bound elsewhere in the program (literal tables, wrappers) do not matter: the helper is replaced, not run.
  const bad = impureNames(src, []).filter((n) => n !== name && !isProgram(n));
  if (!bad.some((n) => GLOBAL_ACCESS.has(n)) || !bad.every((n) => GLOBAL_ACCESS.has(n) || layerParams.includes(n))) return null;
  return stmt.type === 'FunctionDeclaration' ? `function ${name}() { return ${SAFE_GLOBAL}; }` : `var ${name} = function () { return ${SAFE_GLOBAL}; };`;
}

export interface PureSlice {
  /** Source of the top-level statements needed to define `names` (original text, joined with '\n;\n'). */
  code: string;
  statements: number;
  /** Names that make the slice impure; empty means it may run in the sandbox. */
  impure: string[];
  /** Requested names that have no program-level binding. */
  missing: string[];
  /** Get-global helpers replaced by a safe-builtins stub (never run). */
  replaced?: string[];
}

/**
 * Slice of `code` that defines the given program-level names (same rules as the decoder pass), plus its purity verdict.
 * Used by agent tools that want to evaluate an expression against a sample's own decoder functions.
 */
export function buildPureSlice(code: string, names: string[], params: string[] = []): PureSlice | { error: string } {
  const b = createSliceBuilder(code);
  return 'error' in b ? b : b(names, params);
}

/** Parse once, then build any number of slices (and their purity verdicts) from the same analysis. */
export function createSliceBuilder(code: string, layerParams: string[] = []): ((names: string[], params?: string[]) => PureSlice) | { error: string } {
  if (!isSafeToParse(code)) return { error: 'input nests too deeply for safe parsing' };
  const a = analyse(code, Number.POSITIVE_INFINITY);
  if (!a) return { error: 'parse failed' };
  return (names: string[], params: string[] = []) => sliceFrom(code, a, names, params, layerParams);
}

function sliceFrom(code: string, a: Analysis, names: string[], params: string[], layerParams: string[] = []): PureSlice {
  const bindings = a.programScope.bindings as Record<string, Binding>;
  const missing = names.filter((n) => !bindings[n]);
  const idx = new Set<number>();
  for (const n of names) if (bindings[n]) for (const i of computeSlice(a, n).indices) idx.add(i);
  const indices = [...idx].sort((x, y) => x - y);
  const replaced: string[] = [];
  const sliceCode = indices.map((i) => {
    const src = code.slice(a.body[i]!.start!, a.body[i]!.end!);
    const stub = globalAccessorStub(a.body[i]!, src, layerParams, (n) => a.programScope.hasOwnBinding(n));
    if (stub) replaced.push(stub.match(/(?:function|var) ([\w$]+)/)![1]!);
    return stub ?? src;
  }).join('\n;\n');
  const safeParams = params.filter((p) => /^[A-Za-z_$][\w$]*$/.test(p));
  return { code: sliceCode, statements: indices.length, impure: indices.length ? impureNames(sliceCode, safeParams) : [], missing, ...(replaced.length ? { replaced } : {}) };
}
