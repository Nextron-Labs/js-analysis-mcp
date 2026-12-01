// Control-flow unflattening for JS-Confuser-style state machines.
//
// Two shapes are recognised:
//  * params model: `function* g(a, b, c, scope = {}) { while (a + b + c !== END) with (scope.x || scope) switch (a + b + c) {...} }`
//    called once as `g(1, 2, 3).next().value` (JS-Confuser control-flow flattening, one generator per function).
//  * array model:  `function f(S, scope = {}, ...) { while (sum(S) !== END) switch (sum(S)) {...} }` where S is a numeric
//    array; every former function of the program is an entry `f([...constant state...], ...)` (whole-program flattening,
//    the 'inz' template).
// From each constant entry state the machine is executed symbolically (exec.ts): state arithmetic is evaluated, state
// updates disappear and state reads become constants. The resulting graph is emitted as straight-line/if-else code when
// it is acyclic, otherwise as a compact renumbered dispatcher with one plain state variable.
// Nothing from the sample runs except (array model) the pure slice that computes the entry state arrays, under the same
// purity gate as the decoder pass.
import generateModule from '@babel/generator';
import { parse } from '@babel/parser';
import traverseModule from '@babel/traverse';
import type { Binding, NodePath } from '@babel/traverse';
import * as t from '@babel/types';
import { isSafeToParse } from '../../oxc-safe.ts';
import type { SandboxEval } from '../../types.ts';
import { buildPureSlice } from '../decoders.ts';
import { Evaluator, UNKNOWN, type StateModel } from './evaluate.ts';
import { Bail, EXIT, Executor, gotoTarget, numberLiteral, type Cfg, type Machine } from './exec.ts';
import { unflattenArgFed } from './argfed.ts';

type TraverseFn = typeof traverseModule.default;
const traverse: TraverseFn = (traverseModule as unknown as { default?: TraverseFn }).default ?? (traverseModule as unknown as TraverseFn);
type GenerateFn = typeof generateModule.default;
const generate: GenerateFn = (generateModule as unknown as { default?: GenerateFn }).default ?? (generateModule as unknown as GenerateFn);
const print = (n: t.Node): string => generate(n, { jsescOption: { minimal: true }, comments: false }).code;

export interface MachineReport {
  name: string;
  model: 'params' | 'array';
  entries: number;
  unflattened: number;
  states: number;
  structured: number; // entries emitted as plain code (others as a compact dispatcher)
  failures: string[];
}

export interface UnflattenResult {
  code: string;
  changed: boolean;
  machines: MachineReport[];
  ms: number;
  error?: string;
}

// ------------------------------------------------------------------ detection

function noopFunctions(program: t.Program): Set<string> {
  const out = new Set<string>();
  for (const s of program.body) {
    if (s.type !== 'FunctionDeclaration' || !s.id || s.params.length) continue;
    const b = s.body.body;
    const selfReset = b.length === 1 && b[0]!.type === 'ExpressionStatement' && b[0].expression.type === 'AssignmentExpression' &&
      b[0].expression.left.type === 'Identifier' && b[0].expression.left.name === s.id.name &&
      t.isFunction(b[0].expression.right) && (b[0].expression.right.body as t.BlockStatement).body?.length === 0 && b[0].expression.right.params.length === 0;
    if (b.length === 0 || selfReset) out.add(s.id.name);
  }
  return out;
}

const plusChain = (e: t.Node, out: t.Node[] = []): t.Node[] => {
  if (e.type === 'BinaryExpression' && e.operator === '+') { plusChain(e.left, out); plusChain(e.right, out); } else out.push(e);
  return out;
};

interface Candidate {
  path: NodePath<t.Function>;
  name: string;
  binding: Binding;
  loop: t.WhileStatement;
  discriminant: t.Expression;
  end: number;
  switchStmt: t.SwitchStatement;
  withObject?: t.Expression;
  model: StateModel;
  /** params model: parameter position of each state variable; array model: [position of the state array]. */
  positions: number[];
  helper?: string;
  loopIndex: number;
  loopIsLast: boolean;
}

function findCandidates(ast: t.File): Candidate[] {
  const out: Candidate[] = [];
  const noState = new Evaluator({ kind: 'params', names: [] });
  traverse(ast, {
    Function(path: NodePath<t.Function>) {
      const fn = path.node;
      if (fn.body.type !== 'BlockStatement') return;
      const loopIndex = fn.body.body.findIndex((s) => s.type === 'WhileStatement' && s.test.type === 'BinaryExpression' && (s.test.operator === '!==' || s.test.operator === '!='));
      const last = fn.body.body[loopIndex];
      if (!last || last.type !== 'WhileStatement') return;
      const loopIsLast = loopIndex === fn.body.body.length - 1;
      const test = last.test;
      if (test.type !== 'BinaryExpression' || (test.operator !== '!==' && test.operator !== '!=') || test.left.type === 'PrivateName') return;
      const end = noState.eval(test.right, []);
      if (typeof end !== 'number') return;
      let body: t.Statement = last.body;
      if (body.type === 'BlockStatement' && body.body.length === 1) body = body.body[0]!;
      let withObject: t.Expression | undefined;
      if (body.type === 'WithStatement') {
        withObject = body.object;
        body = body.body.type === 'BlockStatement' && body.body.body.length === 1 ? body.body.body[0]! : body.body;
      }
      if (body.type !== 'SwitchStatement' || print(body.discriminant) !== print(test.left)) return;
      // Name and binding of the machine function.
      let name: string | undefined;
      if (fn.type === 'FunctionDeclaration' && fn.id) name = fn.id.name;
      else if (path.parentPath.isVariableDeclarator() && path.parent.type === 'VariableDeclarator' && path.parent.id.type === 'Identifier') name = path.parent.id.name;
      if (!name) return;
      const binding = (fn.type === 'FunctionDeclaration' ? path.parentPath.scope : path.scope.parent ?? path.scope).getBinding(name);
      if (!binding) return;
      const paramNames = fn.params.map((p) => (p.type === 'Identifier' ? p.name : p.type === 'AssignmentPattern' && p.left.type === 'Identifier' ? p.left.name : null));
      // Known shapes of default-valued parameters (`scope = { a: {} }`), for hidden case labels.
      const knownObjects = new Map<string, Set<string>>();
      const shape = (path: string, o: t.ObjectExpression): void => {
        const keys = new Set<string>();
        for (const pr of o.properties) {
          if (pr.type !== 'ObjectProperty' || pr.computed && pr.key.type !== 'StringLiteral') { knownObjects.delete(path); return; }
          const k = pr.key.type === 'Identifier' ? pr.key.name : pr.key.type === 'StringLiteral' ? pr.key.value : null;
          if (k === null) return;
          keys.add(k);
          if (pr.value.type === 'ObjectExpression') shape(`${path}.${k}`, pr.value);
        }
        knownObjects.set(path, keys);
      };
      for (const p of fn.params) if (p.type === 'AssignmentPattern' && p.left.type === 'Identifier' && p.right.type === 'ObjectExpression') shape(p.left.name, p.right);
      const terms = plusChain(test.left);
      if (terms.every((x) => x.type === 'Identifier' && paramNames.includes(x.name))) {
        const names = terms.map((x) => (x as t.Identifier).name);
        if (new Set(names).size !== names.length) return;
        out.push({ path, name, binding, loop: last, discriminant: test.left, end, switchStmt: body, withObject, model: { kind: 'params', names, knownObjects }, positions: names.map((n) => paramNames.indexOf(n)), loopIndex, loopIsLast });
      } else if (test.left.type === 'CallExpression' && test.left.callee.type === 'Identifier' && test.left.arguments.length === 1 &&
        test.left.arguments[0]!.type === 'Identifier' && paramNames.includes(test.left.arguments[0].name)) {
        const arr = test.left.arguments[0].name;
        out.push({ path, name, binding, loop: last, discriminant: test.left, end, switchStmt: body, withObject,
          model: { kind: 'array', names: [arr], sumHelpers: new Set(), knownObjects }, positions: [paramNames.indexOf(arr)], helper: test.left.callee.name, loopIndex, loopIsLast });
      }
    },
  });
  return out;
}

// ------------------------------------------------------------------ emission

function successors(stmts: t.Statement[], out: string[] = []): string[] {
  for (const s of stmts) {
    const g = gotoTarget(s);
    if (g) out.push(g);
    else if (s.type === 'IfStatement') {
      successors((s.consequent as t.BlockStatement).body, out);
      if (s.alternate) successors((s.alternate as t.BlockStatement).body, out);
    } else if (s.type === 'BlockStatement') successors(s.body, out);
  }
  return out;
}

function replaceGotos(stmts: t.Statement[], f: (key: string) => t.Statement[]): t.Statement[] {
  return stmts.flatMap((s) => {
    const g = gotoTarget(s);
    if (g) return f(g);
    if (s.type === 'IfStatement') {
      return [t.ifStatement(s.test, t.blockStatement(replaceGotos((s.consequent as t.BlockStatement).body, f)),
        s.alternate ? t.blockStatement(replaceGotos((s.alternate as t.BlockStatement).body, f)) : null)];
    }
    if (s.type === 'BlockStatement') return [t.blockStatement(replaceGotos(s.body, f))];
    return [s];
  });
}

class NotStructured extends Error {}

/** AST node count of statements, or Infinity when larger than `limit` or containing a function. */
function astSize(stmts: t.Statement[], limit: number): number {
  let n = 0;
  const visit = (x: t.Node): void => {
    if (n > limit) return;
    if (t.isFunction(x) || x.type === 'ClassBody') { n = Infinity; return; }
    n++;
    for (const k of t.VISITOR_KEYS[x.type] ?? []) {
      const c = (x as unknown as Record<string, unknown>)[k];
      if (Array.isArray(c)) c.forEach((y) => y && visit(y as t.Node));
      else if (c) visit(c as t.Node);
    }
  };
  stmts.forEach(visit);
  return n > limit ? Infinity : n;
}

/** Graph -> statements. Acyclic graphs become plain code (small merge targets duplicated); others a compact dispatcher. */
export function emitCfg(cfg: Cfg, withObject?: t.Expression, exitMode: 'return' | 'break' = 'return'): { stmts: t.Statement[]; structured: boolean } {
  if (cfg.entry === EXIT) return { stmts: [], structured: true };
  const EXIT_LABEL = t.identifier('__jsa_exit');
  let exitUsed = false;
  const finish = (stmts: t.Statement[], structured: boolean) => {
    const body = trimTrailingExit(stmts);
    return { stmts: exitUsed && hasExitBreak(body) ? [t.labeledStatement(EXIT_LABEL, t.blockStatement(body))] : body, structured };
  };
  const wrap = (s: t.Statement[]): t.Statement[] => (withObject ? [t.withStatement(t.cloneNode(withObject, true), t.blockStatement(s))] : s);
  const preds = new Map<string, number>();
  for (const n of cfg.nodes.values()) for (const k of successors(n.body)) preds.set(k, (preds.get(k) ?? 0) + 1);
  // Back edges (cycles) via iterative DFS.
  const backTargets = new Set<string>();
  const color = new Map<string, number>();
  const order: string[] = [];
  const stack: [string, number][] = [[cfg.entry, 0]];
  color.set(cfg.entry, 1);
  while (stack.length) {
    const top = stack[stack.length - 1]!;
    const succ = successors(cfg.nodes.get(top[0])!.body).filter((k) => k !== EXIT);
    if (top[1] < succ.length) {
      const k = succ[top[1]++]!;
      const c = color.get(k) ?? 0;
      if (c === 1) backTargets.add(k);
      else if (c === 0) { color.set(k, 1); stack.push([k, 0]); }
    } else {
      color.set(top[0], 2);
      order.push(top[0]);
      stack.pop();
    }
  }
  order.reverse();
  // Leaving the machine: `return;` when the loop ended the function, otherwise jump past the replaced loop.
  const exitStmt = (): t.Statement[] => {
    if (exitMode === 'return') return [t.returnStatement()];
    exitUsed = true;
    return [t.breakStatement(EXIT_LABEL)];
  };

  if (!backTargets.size) {
    try {
      let budget = 1500;
      const emit = (key: string): t.Statement[] => wrap(replaceGotos(cfg.nodes.get(key)!.body, (k) => {
        if (k === EXIT) return exitStmt();
        const target = cfg.nodes.get(k)!;
        if ((preds.get(k) ?? 0) > 1) {
          // Duplicate only small merge targets, and never code that defines functions.
          const size = astSize(target.body, 300);
          if (size === Infinity || (budget -= size) < 0) throw new NotStructured();
        }
        return emit(k);
      }));
      return finish(emit(cfg.entry), true);
    } catch (e) {
      if (!(e instanceof NotStructured)) throw e;
    }
  }

  // Dispatcher: one case per entry / merge point / loop header; single-predecessor chains are inlined.
  const labelled = order.filter((k) => k === cfg.entry || (preds.get(k) ?? 0) > 1 || backTargets.has(k));
  const num = new Map(labelled.map((k, i) => [k, i]));
  const S = t.identifier('__jsa_state');
  const L = t.identifier('__jsa_flow');
  const inline = (key: string): t.Statement[] => wrap(replaceGotos(cfg.nodes.get(key)!.body, (k) => {
    if (k === EXIT) return exitStmt();
    if (num.has(k)) return [t.expressionStatement(t.assignmentExpression('=', S, t.numericLiteral(num.get(k)!))), t.continueStatement(L)];
    return inline(k);
  }));
  const cases = labelled.map((k) => t.switchCase(t.numericLiteral(num.get(k)!), [t.blockStatement(inline(k))]));
  return finish([
    t.variableDeclaration('var', [t.variableDeclarator(S, t.numericLiteral(0))]),
    t.labeledStatement(L, t.forStatement(null, null, null, t.switchStatement(S, cases))),
  ], false);
}

function hasExitBreak(stmts: t.Statement[]): boolean {
  let found = false;
  const visit = (n: t.Node): void => {
    if (found || !n || typeof n !== 'object' || t.isFunction(n)) return;
    if (n.type === 'BreakStatement' && n.label?.name === '__jsa_exit') { found = true; return; }
    for (const k of t.VISITOR_KEYS[n.type] ?? []) {
      const c = (n as unknown as Record<string, unknown>)[k];
      if (Array.isArray(c)) c.forEach((x) => x && visit(x as t.Node));
      else if (c) visit(c as t.Node);
    }
  };
  stmts.forEach(visit);
  return found;
}

/** A final `return;` / `break __jsa_exit;` at the very end is implied. */
function trimTrailingExit(stmts: t.Statement[]): t.Statement[] {
  const last = stmts.at(-1);
  if ((last?.type === 'ReturnStatement' && !last.argument) || (last?.type === 'BreakStatement' && last.label?.name === '__jsa_exit')) return stmts.slice(0, -1);
  if (last?.type === 'WithStatement' && last.body.type === 'BlockStatement') {
    return [...stmts.slice(0, -1), t.withStatement(last.object, t.blockStatement(trimTrailingExit(last.body.body)))];
  }
  return stmts;
}

// ------------------------------------------------------------------ entry states (array model)

/** Referenced identifiers of an expression (not property names / object keys); null if one is not program-level. */
function freeProgramNames(node: t.Node, isProgramBinding: (n: string) => boolean): Set<string> | null {
  const names = new Set<string>();
  let ok = true;
  const visit = (n: t.Node, parent?: t.Node, key?: string): void => {
    if (!ok || !n || typeof n !== 'object') return;
    if (t.isFunction(n)) { ok = false; return; } // keep entry expressions simple
    if (n.type === 'Identifier') {
      const isName = parent && ((key === 'property' && (parent as t.MemberExpression).computed === false) || (key === 'key' && !(parent as t.ObjectProperty).computed));
      if (!isName) {
        if (!isProgramBinding(n.name)) ok = false;
        names.add(n.name);
      }
      return;
    }
    for (const k of t.VISITOR_KEYS[n.type] ?? []) {
      const c = (n as unknown as Record<string, unknown>)[k];
      if (Array.isArray(c)) c.forEach((x) => x && visit(x as t.Node, n, k));
      else if (c) visit(c as t.Node, n, k);
    }
  };
  visit(node);
  return ok ? names : null;
}

interface EntryBatch {
  helperOk: Map<string, boolean>;
  entries: Map<string, number[]>;
  error?: string;
}

/**
 * One pure slice + one sandbox call for all array-model machines of a round: verifies every dispatch helper is a sum
 * and computes every constant entry state (e.g. `[...slice(0, 6), -254, ...]`).
 */
async function evaluateArrayEntries(code: string, candidates: Candidate[], sandbox: SandboxEval, maxEntries: number): Promise<EntryBatch> {
  const batch: EntryBatch = { helperOk: new Map(), entries: new Map() };
  const arrays = candidates.filter((c) => c.model.kind === 'array');
  if (!arrays.length) return batch;
  const programScope = arrays[0]!.path.scope.getProgramParent();
  const isProgramBinding = (n: string) => programScope.hasOwnBinding(n);
  const helpers = new Set(arrays.map((c) => c.helper!).filter(isProgramBinding));
  const names = new Set<string>(helpers);
  const exprs = new Map<string, true>();
  for (const c of arrays) {
    const pos = c.positions[0]!;
    for (const r of c.binding.referencePaths) {
      const p = r.parentPath;
      if (!p?.isCallExpression() || p.node.callee !== r.node) continue;
      const a = p.node.arguments[pos];
      if (!a || a.type === 'SpreadElement' || a.type === 'ArgumentPlaceholder') continue;
      const src = code.slice(a.start!, a.end!);
      if (exprs.has(src) || exprs.size >= maxEntries * 4) continue;
      const free = freeProgramNames(a, isProgramBinding);
      if (!free) continue;
      free.forEach((n) => names.add(n));
      exprs.set(src, true);
    }
  }
  if (!names.size) return { ...batch, error: 'no verifiable helper or entry state' };
  const slice = buildPureSlice(code, [...names]);
  if ('error' in slice) return { ...batch, error: slice.error };
  if (slice.impure.length) return { ...batch, error: `entry states need impure code (${slice.impure.slice(0, 5).join(', ')})` };
  const hl = [...helpers];
  const ex = [...exprs.keys()];
  // Each entry is evaluated on its own so one failing expression does not lose the others.
  const guarded = (e: string) => `(function(){try{return ${e}}catch(_){return null}})()`;
  let values: unknown;
  try {
    values = await sandbox(`(function(){\n${slice.code}\n;return [[${hl.map((h) => guarded(`[${h}([1,2,3]), ${h}([5,-7]), ${h}([])]`)).join(',')}], [${ex.map(guarded).join(',\n')}]];})()`);
  } catch (e) {
    return { ...batch, error: `entry evaluation failed: ${(e as Error).message.slice(0, 200)}` };
  }
  const [hv, ev] = (Array.isArray(values) ? values : [[], []]) as [unknown[], unknown[]];
  hl.forEach((h, i) => batch.helperOk.set(h, JSON.stringify(hv?.[i]) === '[6,-2,0]'));
  ex.forEach((src, i) => {
    const v = ev?.[i];
    if (Array.isArray(v) && v.length && v.every((x) => typeof x === 'number')) batch.entries.set(src, v as number[]);
  });
  return batch;
}

// ------------------------------------------------------------------ main

export interface UnflattenOptions {
  maxStatesPerEntry?: number;
  /** Only these machine names (debugging / bisecting). */
  only?: string[];
  /** Max entries per array-model machine (default 2000). */
  maxEntries?: number;
}

/**
 * Unflatten every recognised state machine. Machines nested inside another machine's cases are handled in later
 * rounds (their outer machine is rewritten first), up to `maxRounds` (default 6).
 */
// Unflattening holds a full Babel AST of the layer (about 1 GB for a 1.5 MB whole-program machine) across async
// sandbox calls, so concurrent runs (batches, parallel MCP requests) are serialised to bound peak memory.
let unflattenQueue: Promise<unknown> = Promise.resolve();
/** Larger inputs are not unflattened (memory); the caller records the skip. */
export const MAX_UNFLATTEN_CHARS = 16 * 1024 * 1024;

export function unflattenStateMachines(code: string, sandbox: SandboxEval, opts: UnflattenOptions & { maxRounds?: number } = {}): Promise<UnflattenResult> {
  if (code.length > MAX_UNFLATTEN_CHARS) {
    return Promise.resolve({ code, changed: false, machines: [], ms: 0, error: `skipped: ${(code.length / 1048576).toFixed(1)} MB is above the unflattening limit` });
  }
  const run = unflattenQueue.then(() => unflattenRounds(code, sandbox, opts));
  unflattenQueue = run.catch(() => undefined);
  return run;
}

async function unflattenRounds(code: string, sandbox: SandboxEval, opts: UnflattenOptions & { maxRounds?: number }): Promise<UnflattenResult> {
  const t0 = performance.now();
  const machines: MachineReport[] = [];
  let current = code;
  let error: string | undefined;
  for (let round = 0; round < (opts.maxRounds ?? 6); round++) {
    const r = await unflattenOnce(current, sandbox, opts);
    machines.push(...r.machines.filter((m) => m.unflattened || m.failures.length));
    if (r.error) error = r.error;
    if (!r.changed) break;
    current = r.code;
  }
  return { code: current, changed: current !== code, machines, ms: Math.round(performance.now() - t0), ...(error ? { error } : {}) };
}

async function unflattenOnce(code: string, sandbox: SandboxEval, opts: UnflattenOptions): Promise<UnflattenResult> {
  const t0 = performance.now();
  const machines: MachineReport[] = [];
  const done = (out: string, error?: string): UnflattenResult => ({ code: out, changed: out !== code, machines, ms: Math.round(performance.now() - t0), ...(error ? { error } : {}) });
  if (!/\bwhile\s*\(/.test(code) || !/\bswitch\s*\(/.test(code)) return done(code);
  if (!isSafeToParse(code)) return done(code, 'input nests too deeply for safe parsing');
  let ast: t.File;
  try {
    ast = parse(code, { sourceType: 'script', errorRecovery: true, allowReturnOutsideFunction: true, allowAwaitOutsideFunction: true });
  } catch (e) {
    return done(code, `parse failed: ${(e as Error).message.slice(0, 200)}`);
  }
  const noop = noopFunctions(ast.program);
  const candidates = findCandidates(ast).filter((c) => !opts.only || opts.only.includes(c.name));
  const edits: { start: number; end: number; text: string }[] = [];
  const batch = await evaluateArrayEntries(code, candidates, sandbox, opts.maxEntries ?? 2000);

  for (const c of candidates) {
    const rep: MachineReport = { name: c.name, model: c.model.kind, entries: 0, unflattened: 0, states: 0, structured: 0, failures: [] };
    machines.push(rep);
    const fn = c.path.node;
    const calls = c.binding.referencePaths.flatMap((r) => {
      const p = r.parentPath;
      return p?.isCallExpression() && p.node.callee === r.node ? [p] : [];
    });
    const insideFn = (p: NodePath) => p.node.start! >= fn.start! && p.node.end! <= fn.end!;
    const otherRefs = c.binding.referencePaths.filter((r) => !insideFn(r) && !(r.parentPath?.isCallExpression() && r.parentPath.node.callee === r.node));

    try {
      if (c.model.kind === 'params') {
        // One generator per function, called with constant state arguments.
        const ev = new Evaluator({ kind: 'params', names: [] });
        const states = new Map<string, number[]>();
        for (const call of calls) {
          const st = c.positions.map((pos) => ev.eval(call.node.arguments[pos] as t.Expression, []));
          if (st.some((v) => typeof v !== 'number')) throw new Bail('call with non-constant state arguments');
          states.set((st as number[]).join(','), st as number[]);
        }
        rep.entries = states.size;
        if (!states.size) throw new Bail('no call site');
        if (states.size > 8) throw new Bail(`${states.size} different entry states`);
        const m: Machine = { name: c.name, fn, model: c.model, loop: c.loop, discriminant: c.discriminant, end: c.end, switchStmt: c.switchStmt, withObject: c.withObject, noopFns: noop };
        // One body per entry state; with several entries they are selected by the incoming state arguments.
        const bodies: { st: number[]; text: string; states: number; structured: boolean }[] = [];
        for (const st of states.values()) {
          const cfg = new Executor(m, { maxNodes: opts.maxStatesPerEntry }).run(st);
          const { stmts, structured } = emitCfg(cfg, c.withObject, c.loopIsLast ? 'return' : 'break');
          bodies.push({ st, text: stmts.map(print).join('\n'), states: cfg.nodes.size, structured });
        }
        rep.states += bodies.reduce((n, b) => n + b.states, 0);
        rep.unflattened = bodies.length;
        rep.structured += bodies.filter((b) => b.structured).length;
        const note = `/* jsa: unflattened ${c.name} (${rep.states} states${bodies.every((b) => b.structured) ? '' : ', loops/merges kept as a compact dispatcher'}) */`;
        let text: string;
        if (bodies.length === 1) text = bodies[0]!.text || '/* jsa: state machine with no reachable code */';
        else {
          const names = c.model.names;
          text = bodies.map((b, i) => `${i ? ' else ' : ''}if (${names.map((n, k) => `${n} === ${b.st[k]}`).join(' && ')}) {\n${b.text}\n}`).join('') +
            ` else {\n${code.slice(c.loop.start!, c.loop.end!)}\n}`; // unseen entry: keep the original machine
        }
        edits.push({ start: c.loop.start!, end: c.loop.end!, text: `${note}\n${text}` });
      } else {
        // Whole-program flattening: one function, many constant entry states.
        if (fn.type !== 'FunctionDeclaration') throw new Bail('array-model machine is not a function declaration');
        const helper = c.helper!;
        if (!batch.helperOk.get(helper)) throw new Bail(batch.error ?? `${helper} is not a verified sum helper`);
        c.model.sumHelpers!.add(helper);
        const pos = c.positions[0]!;
        const exprs = new Map<string, number[] | null>();
        for (const call of calls) {
          const a = call.node.arguments[pos];
          if (!a || a.type === 'SpreadElement' || a.type === 'ArgumentPlaceholder') continue;
          const src = code.slice(a.start!, a.end!);
          exprs.set(src, batch.entries.get(src) ?? null);
        }
        rep.entries = exprs.size;
        if (![...exprs.values()].some(Boolean)) throw new Bail(batch.error ?? 'no constant entry state');
        // Stable entry numbering by first appearance.
        const entryId = new Map<string, number>();
        for (const call of [...calls].sort((x, y) => x.node.start! - y.node.start!)) {
          const a = call.node.arguments[pos];
          const src = a ? code.slice(a.start!, a.end!) : '';
          if (exprs.get(src) && !entryId.has(src)) entryId.set(src, entryId.size);
        }
        const entryName = (k: number) => `${c.name}__e${k}`;
        const rewriteCall = (call: t.CallExpression): t.Expression | null => {
          if (call.callee.type !== 'Identifier' || call.callee.name !== c.name || call.start == null) return null;
          const a = call.arguments[pos];
          const k = a && a.start != null ? entryId.get(code.slice(a.start, a.end!)) : undefined;
          if (k === undefined) return null;
          return t.callExpression(t.identifier(entryName(k)), call.arguments.filter((_, i) => i !== pos));
        };
        const m: Machine = { name: c.name, fn, model: { ...c.model, length: undefined }, loop: c.loop, discriminant: c.discriminant, end: c.end, switchStmt: c.switchStmt, withObject: c.withObject, noopFns: noop };
        const restParams = fn.params.filter((_, i) => i !== pos).map((p) => code.slice(p.start!, p.end!)).join(', ');
        const prefix = fn.body.body.slice(0, c.loopIndex);
        const suffix = fn.body.body.slice(c.loopIndex + 1);
        const generated: string[] = [];
        let failed = 0;
        for (const [src, k] of entryId) {
          const state = exprs.get(src)!;
          try {
            const ex = new Executor(m, { maxNodes: opts.maxStatesPerEntry, rewriteCall });
            const cfg = ex.run(state);
            const { stmts, structured } = emitCfg(cfg, c.withObject, suffix.length ? 'break' : 'return');
            const pre = prefix.map((s) => ex.subst(s, state) as t.Statement);
            if (suffix.some((s) => ex.readsState(s))) throw new Bail('code after the loop reads the state');
            rep.states += cfg.nodes.size;
            rep.unflattened++;
            rep.structured += structured ? 1 : 0;
            generated.push(`function ${entryName(k)}(${restParams}) {\n${[...pre, ...stmts, ...suffix].map(print).join('\n')}\n}`);
          } catch (e) {
            if (!(e instanceof Bail)) throw e;
            failed++;
            if (rep.failures.length < 10) rep.failures.push(`entry ${k}: ${e.message}`);
            // Keeps the original behaviour: forward to the flattened function with this entry's state.
            const before = Array.from({ length: pos }, (_, i) => `__a${i}`);
            generated.push(`function ${entryName(k)}(${[...before, '...__rest'].join(', ')}) {\n  /* jsa: not unflattened (${e.message}) */\n  return ${c.name}(${[...before, src, '...__rest'].join(', ')});\n}`);
          }
        }
        if (!rep.unflattened) throw new Bail(rep.failures[0] ?? 'no entry could be unflattened');
        // Call sites outside the machine function -> entry functions.
        for (const call of calls) {
          if (insideFn(call)) continue;
          const r = rewriteCall(call.node);
          if (r) edits.push({ start: call.node.start!, end: call.node.end!, text: print(r) });
        }
        const allResolved = !otherRefs.length && failed === 0 && calls.every((call) => insideFn(call) || rewriteCall(call.node));
        const header = `/* jsa: ${c.name} was a flattened state machine: ${rep.unflattened} entry function(s) ${entryName(0)}..${entryName(entryId.size - 1)} below */`;
        if (allResolved) edits.push({ start: fn.body.start!, end: fn.body.end!, text: `{\n  ${header.replace('below', 'follow')}\n  throw new Error("jsa: replaced by entry functions");\n}` });
        edits.push({ start: fn.end!, end: fn.end!, text: `\n${allResolved ? '' : `${header}\n`}${generated.join('\n')}` });
      }
    } catch (e) {
      if (!(e instanceof Bail)) throw e;
      rep.failures.unshift(e.message);
    }
  }

  // Argument-fed machines (state passed in as the first argument, found through forwarders).
  await unflattenArgFed(code, ast, sandbox, noop, opts, edits, machines);

  if (!edits.length) return done(code);
  // Outer edits win: drop every edit that lies strictly inside another replaced range (nested machines are picked up
  // again in the next round, inside the rewritten outer code). Then apply from the end.
  const ranges = edits.filter((e) => e.end > e.start).sort((a, b) => a.start - b.start || b.end - a.end);
  const outer: typeof ranges = [];
  for (const r of ranges) if (!outer.length || r.start >= outer[outer.length - 1]!.end) outer.push(r);
  const kept = edits.filter((e) => e.end > e.start
    ? outer.includes(e)
    : !outer.some((o) => e.start > o.start && e.start < o.end)); // insertions inside a replaced range are dropped
  kept.sort((a, b) => b.start - a.start || b.end - a.end);
  let out = code;
  for (const e of kept) out = out.slice(0, e.start) + e.text + out.slice(e.end);
  // Safety net: the result must still parse.
  try {
    const check = parse(out, { sourceType: 'script', errorRecovery: true, allowReturnOutsideFunction: true, allowAwaitOutsideFunction: true });
    if (check.errors?.length) return done(code, `unflattened code does not parse: ${String(check.errors[0]?.message).slice(0, 200)}`);
  } catch (e) {
    return done(code, `unflattened code does not parse: ${(e as Error).message.slice(0, 200)}`);
  }
  return done(out);
}

export { UNKNOWN };
export { numberLiteral };
