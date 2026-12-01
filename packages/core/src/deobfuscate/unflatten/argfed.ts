// Argument-fed state machines (js-confuser 2.x nested functions, after whole-program unflattening):
//
//   function E(R = { ... }, rt, ARG) {
//     [R.Q.st, R.Q.a = {...}, R.Q.b] = ARG;                       // the state arrives as ARG[0]
//     while (sum(R.Q.st) !== END) switch (sum(R.Q.st)) { ... }
//     return undefined;
//   }
//   R.X.fn = function (...A) { return E({ ... }, rt, A); };       // forwarder, kept in a scope object
//   ... (1, R.X.fn)([30, ...slice(1, 8), -151, ...], a, b) ...    // callers pass the constant state
//
// Entries are found through direct calls and forwarders (by scope key, as for scope-object decoders), their state
// expressions are evaluated in one pure slice, and every machine is executed symbolically per entry (exec.ts, array
// model with a property-path state). The loop is replaced by one unflattened body per known initial state, selected
// by the initial dispatch value; any other state still runs the original loop, so call sites stay untouched.
import generateModule from '@babel/generator';
import traverseModule from '@babel/traverse';
import type { Binding, NodePath } from '@babel/traverse';
import * as t from '@babel/types';
import type { SandboxEval } from '../../types.ts';
import { createSliceBuilder } from '../decoders.ts';
import { Evaluator, memberPath, type StateModel } from './evaluate.ts';
import { Bail, Executor, type Machine } from './exec.ts';
import { emitCfg, type MachineReport } from './index.ts';

type TraverseFn = typeof traverseModule.default;
const traverse: TraverseFn = (traverseModule as unknown as { default?: TraverseFn }).default ?? (traverseModule as unknown as TraverseFn);
type GenerateFn = typeof generateModule.default;
const generate: GenerateFn = (generateModule as unknown as { default?: GenerateFn }).default ?? (generateModule as unknown as GenerateFn);
const print = (n: t.Node): string => generate(n, { jsescOption: { minimal: true }, comments: false }).code;

interface ArgFed {
  fn: NodePath<t.Function>;
  binding: Binding;
  name: string;
  argIndex: number;
  statePath: string;
  stateSrc: string; // source of the state path in the dispatch call
  loop: t.WhileStatement;
  loopIsLast: boolean;
  switchStmt: t.SwitchStatement;
  discriminant: t.Expression;
  end: number;
  helper: string;
  knownObjects: Map<string, Set<string>>;
}

const paramName = (p: t.Node): string | null =>
  p.type === 'Identifier' ? p.name : p.type === 'AssignmentPattern' && p.left.type === 'Identifier' ? p.left.name : null;

/** `ROOT.S.P` -> `S.P` (scope-object key, independent of the root variable). */
const scopeKey = (path: string | null): string | null => {
  if (!path) return null;
  const parts = path.split('.');
  return parts.length === 3 ? `${parts[1]}.${parts[2]}` : null;
};

function knownShapes(fn: t.Function): Map<string, Set<string>> {
  const known = new Map<string, Set<string>>();
  const shape = (path: string, o: t.ObjectExpression): void => {
    const keys = new Set<string>();
    for (const pr of o.properties) {
      if (pr.type !== 'ObjectProperty') return;
      const k = pr.key.type === 'Identifier' && !pr.computed ? pr.key.name : pr.key.type === 'StringLiteral' ? pr.key.value : null;
      if (k === null) return;
      keys.add(k);
      if (pr.value.type === 'ObjectExpression') shape(`${path}.${k}`, pr.value);
    }
    known.set(path, keys);
  };
  for (const p of fn.params) if (p.type === 'AssignmentPattern' && p.left.type === 'Identifier' && p.right.type === 'ObjectExpression') shape(p.left.name, p.right);
  return known;
}

/** Does `node` write the state path or one of its elements? */
function writesPath(node: t.Node, statePath: string): boolean {
  let found = false;
  const visit = (n: t.Node): void => {
    if (found || !n || typeof n !== 'object') return;
    if (n.type === 'AssignmentExpression' || n.type === 'UpdateExpression') {
      const target = n.type === 'AssignmentExpression' ? n.left : n.argument;
      const p = memberPath(target) ?? (target.type === 'MemberExpression' ? memberPath(target.object) : null);
      if (p === statePath) found = true;
    }
    for (const k of t.VISITOR_KEYS[n.type] ?? []) {
      const c = (n as unknown as Record<string, unknown>)[k];
      if (Array.isArray(c)) c.forEach((x) => x && visit(x as t.Node));
      else if (c) visit(c as t.Node);
    }
  };
  visit(node);
  return found;
}

function findArgFed(ast: t.File, code: string): ArgFed[] {
  const out: ArgFed[] = [];
  const noState = new Evaluator({ kind: 'params', names: [] });
  traverse(ast, {
    Function(path: NodePath<t.Function>) {
      const fn = path.node;
      if (fn.type !== 'FunctionDeclaration' || !fn.id || fn.body.type !== 'BlockStatement') return;
      const body = fn.body.body;
      const params = fn.params.map(paramName);
      for (let wi = 0; wi < body.length; wi++) {
        const loop = body[wi]!;
        if (loop.type !== 'WhileStatement' || loop.test.type !== 'BinaryExpression' || (loop.test.operator !== '!==' && loop.test.operator !== '!=')) continue;
        const d = loop.test.left;
        if (d.type !== 'CallExpression' || d.callee.type !== 'Identifier' || d.arguments.length !== 1) continue;
        const statePath = memberPath(d.arguments[0]!);
        if (!statePath || !statePath.includes('.')) continue; // variable-held state is the plain array model
        const end = noState.eval(loop.test.right, []);
        if (typeof end !== 'number') continue;
        let sw: t.Statement = loop.body;
        if (sw.type === 'BlockStatement' && sw.body.length === 1) sw = sw.body[0]!;
        if (sw.type !== 'SwitchStatement' || print(sw.discriminant) !== print(d)) continue;
        // `[STATE, ...] = ARG` earlier in the body, ARG a parameter.
        let argIndex = -1;
        let destructAt = -1;
        for (const [si, s] of body.slice(0, wi).entries()) {
          if (s.type !== 'ExpressionStatement' || s.expression.type !== 'AssignmentExpression' || s.expression.operator !== '=') continue;
          const { left, right } = s.expression;
          if (left.type === 'ArrayPattern' && left.elements[0] && memberPath(left.elements[0]) === statePath && right.type === 'Identifier') {
            argIndex = params.indexOf(right.name);
            destructAt = si;
          }
        }
        if (argIndex < 0) continue;
        // The executor starts from the call-site state: nothing between the destructuring and the loop may change it.
        const between = body.slice(destructAt + 1, wi);
        if (between.some((s) => writesPath(s, statePath))) continue;
        const binding = path.parentPath.scope.getBinding(fn.id.name);
        if (!binding) continue;
        out.push({ fn: path, binding, name: fn.id.name, argIndex, statePath, stateSrc: code.slice(d.arguments[0]!.start!, d.arguments[0]!.end!), loop, loopIsLast: wi === body.length - 1,
          switchStmt: sw, discriminant: d, end, helper: d.callee.name, knownObjects: knownShapes(fn) });
        break;
      }
    },
  });
  return out;
}

/** State expressions reaching each machine: direct calls `E(.., [STATE, ..], ..)` and forwarder calls `fwd(STATE, ..)`. */
function entryExpressions(ast: t.File, machines: ArgFed[]): Map<ArgFed, t.Expression[]> {
  const out = new Map<ArgFed, t.Expression[]>(machines.map((m) => [m, []]));
  const byBinding = new Map(machines.map((m) => [m.binding, m]));
  // Forwarders: function (...A) { return E(..., A, ...); } with A at E's argument position.
  const fwdByKey = new Map<string, ArgFed>();
  const fwdByBinding = new Map<Binding, ArgFed>();
  traverse(ast, {
    CallExpression(p: NodePath<t.CallExpression>) {
      const callee = p.node.callee;
      if (callee.type === 'Identifier') {
        const m = byBinding.get(p.scope.getBinding(callee.name)!);
        if (m) {
          const a = p.node.arguments[m.argIndex];
          if (a?.type === 'ArrayExpression' && a.elements[0] && a.elements[0].type !== 'SpreadElement') out.get(m)!.push(a.elements[0] as t.Expression);
          // Is this call the body of a forwarder?
          const fnp = p.getFunctionParent();
          const f = fnp?.node;
          const ret = p.parentPath;
          const rest = f && f.type === 'FunctionExpression' && f.params.length === 1 ? f.params[0] : undefined;
          if (f && f.type === 'FunctionExpression' && ret?.isReturnStatement() && f.body.body.length === 1 && rest?.type === 'RestElement' &&
            rest.argument.type === 'Identifier' && a?.type === 'Identifier' && a.name === rest.argument.name) {
            const holder = fnp!.parentPath;
            if (holder?.isAssignmentExpression()) {
              const k = scopeKey(memberPath(holder.node.left));
              if (k) fwdByKey.set(k, m);
            } else if (holder?.isVariableDeclarator() && holder.node.id.type === 'Identifier') {
              const b = holder.scope.getBinding(holder.node.id.name);
              if (b) fwdByBinding.set(b, m);
            }
          }
        }
      }
    },
  });
  if (!fwdByKey.size && !fwdByBinding.size) return out;
  traverse(ast, {
    CallExpression(p: NodePath<t.CallExpression>) {
      let callee: t.Node = p.node.callee;
      if (callee.type === 'SequenceExpression' && callee.expressions.length === 2 && callee.expressions[0]!.type === 'NumericLiteral') callee = callee.expressions[1]!;
      const m = callee.type === 'Identifier' ? fwdByBinding.get(p.scope.getBinding(callee.name)!) : fwdByKey.get(scopeKey(memberPath(callee)) ?? '');
      const a = p.node.arguments[0];
      if (m && a && a.type !== 'SpreadElement' && a.type !== 'ArgumentPlaceholder') out.get(m)!.push(a as t.Expression);
    },
  });
  return out;
}

/** Referenced names of an expression; null when one is not a program-level binding (or a function is involved). */
function freeNames(node: t.Node, isProgram: (n: string) => boolean): Set<string> | null {
  const names = new Set<string>();
  let ok = true;
  const visit = (n: t.Node, parent?: t.Node, key?: string): void => {
    if (!ok || !n || typeof n !== 'object') return;
    if (t.isFunction(n)) { ok = false; return; }
    if (n.type === 'Identifier') {
      const isName = parent && ((key === 'property' && (parent as t.MemberExpression).computed === false) || (key === 'key' && !(parent as t.ObjectProperty).computed));
      if (!isName) { if (!isProgram(n.name)) ok = false; names.add(n.name); }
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

export async function unflattenArgFed(
  code: string,
  ast: t.File,
  sandbox: SandboxEval,
  noopFns: Set<string>,
  opts: { maxStatesPerEntry?: number; only?: string[] },
  edits: { start: number; end: number; text: string }[],
  reports: MachineReport[],
): Promise<void> {
  const machines = findArgFed(ast, code).filter((m) => !opts.only || opts.only.includes(m.name));
  if (!machines.length) return;
  const exprs = entryExpressions(ast, machines);
  const programScope = machines[0]!.fn.scope.getProgramParent();
  const isProgram = (n: string) => programScope.hasOwnBinding(n);
  // One batch: verify sum helpers and evaluate every state expression.
  const helpers = [...new Set(machines.map((m) => m.helper))].filter(isProgram);
  const names = new Set<string>(helpers);
  const srcs = new Map<string, true>();
  for (const list of exprs.values()) {
    for (const e of list) {
      const f = freeNames(e, isProgram);
      if (!f) continue;
      f.forEach((n) => names.add(n));
      srcs.set(code.slice(e.start!, e.end!), true);
    }
  }
  const values = new Map<string, number[]>();
  const helperOk = new Set<string>();
  let batchError = '';
  if (names.size) {
    const builder = createSliceBuilder(code);
    const slice = 'error' in builder ? builder : builder([...names]);
    if ('error' in slice) batchError = slice.error;
    else if (slice.impure.length) batchError = `entry states need impure code (${slice.impure.slice(0, 5).join(', ')})`;
    else {
      const guarded = (e: string) => `(function(){try{return ${e}}catch(_){return null}})()`;
      const ex = [...srcs.keys()];
      try {
        const v = await sandbox(`(function(){\n${slice.code}\n;return [[${helpers.map((h) => guarded(`[${h}([1,2,3]), ${h}([5,-7]), ${h}([])]`)).join(',')}], [${ex.map(guarded).join(',\n')}]];})()`);
        const [hv, ev] = (Array.isArray(v) ? v : [[], []]) as [unknown[], unknown[]];
        helpers.forEach((h, i) => { if (JSON.stringify(hv?.[i]) === '[6,-2,0]') helperOk.add(h); });
        ex.forEach((src, i) => {
          const x = ev?.[i];
          if (Array.isArray(x) && x.length && x.every((y) => typeof y === 'number')) values.set(src, x as number[]);
        });
      } catch (e) {
        batchError = `entry evaluation failed: ${(e as Error).message.slice(0, 200)}`;
      }
    }
  }

  for (const [mi, m] of machines.entries()) {
    const rep: MachineReport = { name: `${m.name} (argument-fed ${m.statePath})`, model: 'array', entries: 0, unflattened: 0, states: 0, structured: 0, failures: [] };
    reports.push(rep);
    const states = new Map<string, number[]>();
    for (const e of exprs.get(m)!) {
      const v = values.get(code.slice(e.start!, e.end!));
      if (v) states.set(v.join(','), v);
    }
    rep.entries = states.size;
    if (!helperOk.has(m.helper)) { rep.failures.push(batchError || `${m.helper} is not a verified sum helper`); continue; }
    if (!states.size) { rep.failures.push(batchError || 'no constant entry state found (no forwarder or call site with a literal state)'); continue; }
    const model: StateModel = { kind: 'array', names: [m.statePath], sumHelpers: new Set([m.helper]), knownObjects: m.knownObjects };
    const machine: Machine = { name: m.name, fn: m.fn.node, model, loop: m.loop, discriminant: m.discriminant, end: m.end, switchStmt: m.switchStmt, noopFns };
    // Each branch is selected by the complete initial state (not just its dispatch value): any other state, even one
    // with the same sum, runs the original loop.
    const branches: string[] = [];
    for (const st of states.values()) {
      try {
        const cfg = new Executor(machine, { maxNodes: opts.maxStatesPerEntry }).run(st);
        const { stmts, structured } = emitCfg(cfg, undefined, m.loopIsLast ? 'return' : 'break');
        rep.states += cfg.nodes.size;
        rep.unflattened++;
        rep.structured += structured ? 1 : 0;
        branches.push(`if (__jsa_entry${mi} === ${JSON.stringify(st.join(','))}) {\n${stmts.map(print).join('\n')}\n}`);
      } catch (e) {
        if (!(e instanceof Bail)) throw e;
        if (rep.failures.length < 10) rep.failures.push(e.message);
      }
    }
    if (!branches.length) continue;
    const original = code.slice(m.loop.start!, m.loop.end!);
    edits.push({
      start: m.loop.start!,
      end: m.loop.end!,
      text: `/* jsa: unflattened argument-fed state machine ${m.statePath} (${rep.unflattened} entr${rep.unflattened === 1 ? 'y' : 'ies'}; other states run the original loop) */\n` +
        `var __jsa_entry${mi} = Array.isArray(${m.stateSrc}) ? ${m.stateSrc}.join(",") : null;\n${branches.join(' else ')} else {\n${original}\n}`,
    });
  }
}
