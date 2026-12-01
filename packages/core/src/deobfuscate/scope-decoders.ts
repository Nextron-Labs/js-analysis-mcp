// Decoders stored in scope objects (js-confuser: `(1, X.W3uGLN5.Kbzlwy)(859, 8)`), after unflattening.
//
// js-confuser moves variables into "scope objects" with unique random names (W3uGLN5, FtNbjz, ...). Every function
// receives the objects it needs, e.g. `vNhyzC__e7({ W3uGLN5: X.W3uGLN5, FtNbjz: {} }, ...)`, so `ANY.W3uGLN5.Kbzlwy` is
// the same property wherever it appears. A string decoder then looks like
//   X.W3uGLN5.t9j44p = "...";                               (in some entry function F(X, ...))
//   X.W3uGLN5.Kbzlwy = function (...a) { return vNhyzC__e7({ W3uGLN5: X.W3uGLN5, ... }, b, a); };
//   ... (1, Y.W3uGLN5.Kbzlwy)(859, 8) ...                   (anywhere)
// This pass rebuilds just enough of that environment in isolated-vm: one shared object per scope-object name, every
// pure definition of a property of those objects (in source order, inside its function's parameter bindings), and
// the program-level functions they reference (pure slice). Then it evaluates the literal-argument calls (twice, in
// two orders, to catch stateful decoders) and inlines primitive results. Purity rules are those of the decoder pass:
// definitions or program code that touch host APIs are never run.
import { parse } from '@babel/parser';
import traverseModule from '@babel/traverse';
import type { Binding, NodePath } from '@babel/traverse';
import * as t from '@babel/types';
import { isSafeToParse } from '../oxc-safe.ts';
import { PURE_GLOBALS } from '../sandbox/purity.ts';
import type { SandboxEval } from '../types.ts';
import { createSliceBuilder, formatLiteral, GLOBAL_ACCESS, SAFE_GLOBAL, slicePurity } from './decoders.ts';
import { memberPath } from './unflatten/evaluate.ts';

type TraverseFn = typeof traverseModule.default;
const traverse: TraverseFn = (traverseModule as unknown as { default?: TraverseFn }).default ?? (traverseModule as unknown as TraverseFn);

export interface ScopeDecoderReport {
  key: string; // e.g. "W3uGLN5.Kbzlwy"
  calls: number;
  distinct: number;
  inlined: number;
  reason: string;
}

export interface ScopeDecoderResult {
  code: string;
  changed: boolean;
  decoders: ScopeDecoderReport[];
  /** Definitions included in the environment / skipped as impure. */
  definitions: { used: number; impure: number };
  ms: number;
  error?: string;
}

interface Site { start: number; end: number; key: string; args: string }
interface Def {
  key: string;
  scope: string;
  code: string;
  start: number;
  fnParams: string[];
  root: string;
  rhsIsFunction: boolean;
  /** Free names resolved through scopes: program-level, safe builtins, or unusable (local variables, host APIs). */
  program: string[];
  bad: string[];
  /** Source of local function declarations (enclosing scopes) the definition needs, included in its wrapper. */
  locals: string[];
  /** Scope-object roots of enclosing functions (`X = { S: {} }` first parameters), bound to the environment root. */
  roots: string[];
  /** Source of each element when the definition is an array of literals (duplicate-literals tables). */
  literalArray?: string[];
}

/** First parameter with an object-literal default: js-confuser's scope-object root (`function f(X = { S: {} }, ...)`). */
function isScopeRootParam(b: { kind: string; path: NodePath }): boolean {
  if (b.kind !== 'param') return false;
  const fn = b.path.parentPath;
  if (!fn?.isFunction()) return false;
  const first = fn.node.params[0];
  return !!first && first.type === 'AssignmentPattern' && first.right.type === 'ObjectExpression' && b.path.node === first;
}



function literalArgs(code: string, args: t.CallExpression['arguments']): string | null {
  const out: string[] = [];
  for (const a of args) {
    if (a.type === 'NumericLiteral' || a.type === 'StringLiteral' || a.type === 'BooleanLiteral' || a.type === 'NullLiteral') out.push(code.slice(a.start!, a.end!));
    else if (a.type === 'UnaryExpression' && a.operator === '-' && a.argument.type === 'NumericLiteral') out.push(code.slice(a.start!, a.end!));
    else return null;
  }
  return out.join(',');
}

/** "ROOT.S.P" / "ROOT.S.x.y.P" -> the path without its root (scope objects nest for nested functions). */
function scopeKey(path: string | null): string | null {
  if (!path) return null;
  const parts = path.split('.');
  return parts.length >= 3 ? parts.slice(1).join('.') : null;
}

/** Element sources of an array of literals (`undefined` allowed, as js-confuser's tables contain it); null otherwise. */
function tableElements(code: string, els: (t.Expression | t.SpreadElement | null)[]): string[] | null {
  if (!els.length) return null;
  const out: string[] = [];
  for (const e of els) {
    if (!e || e.type === 'SpreadElement') return null;
    const isLit = e.type === 'NumericLiteral' || e.type === 'StringLiteral' || e.type === 'BooleanLiteral' || e.type === 'NullLiteral' ||
      (e.type === 'UnaryExpression' && e.operator === '-' && e.argument.type === 'NumericLiteral') || (e.type === 'Identifier' && e.name === 'undefined');
    if (!isLit) return null;
    out.push(code.slice(e.start!, e.end!));
  }
  return out;
}

const paramName = (p: t.Node): string | null =>
  p.type === 'Identifier' ? p.name : p.type === 'AssignmentPattern' && p.left.type === 'Identifier' ? p.left.name : p.type === 'RestElement' && p.argument.type === 'Identifier' ? p.argument.name : null;

/**
 * Free names of a definition, resolved with Babel scopes. Local function declarations of enclosing scopes are pulled
 * in by source (recursively); parameters of the defining function are bound by the wrapper; anything else local is a
 * runtime value the environment cannot provide.
 */
function resolveDeps(def: NodePath, fn: NodePath<t.Function>): { program: string[]; bad: string[]; locals: string[]; roots: string[] } {
  const program = new Set<string>();
  const bad = new Set<string>();
  const roots = new Set<string>();
  const locals = new Map<t.Node, string>();
  const ownParams = new Set(fn.node.params.map(paramName).filter((x): x is string => !!x));
  const seen = new Set<t.Node>();
  const visit = (root: NodePath, rootFn: NodePath<t.Function> | null) => {
    root.traverse({
      Identifier(ip: NodePath<t.Identifier>) {
        if (!ip.isReferencedIdentifier()) return;
        const name = ip.node.name;
        const b = ip.scope.getBinding(name);
        if (!b) {
          if (!PURE_GLOBALS.has(name)) bad.add(name);
          return;
        }
        // Declared inside what we are visiting: internal.
        if (b.path.node.start! >= root.node.start! && b.path.node.end! <= root.node.end!) return;
        if (b.scope.path.isProgram()) { program.add(name); return; }
        if (b.kind === 'param' && b.scope === fn.scope && ownParams.has(name) && rootFn === null) return;
        if (b.kind === 'hoisted' && b.path.isFunctionDeclaration()) {
          // Re-declared with a different body: hoisting makes the last declaration win, not the one Babel binds.
          if (b.constantViolations.some((v) => !v.isFunctionDeclaration() || v.toString() !== b.path.toString())) { bad.add(name); return; }
          if (!seen.has(b.path.node)) {
            seen.add(b.path.node);
            locals.set(b.path.node, b.path.toString());
            visit(b.path, b.path as NodePath<t.Function>);
          }
          return;
        }
        if (b.kind === 'param' && b.scope === fn.scope && ownParams.has(name)) return;
        if (isScopeRootParam(b)) { roots.add(name); return; }
        bad.add(name);
      },
    });
  };
  visit(def, null);
  return { program: [...program], bad: [...bad], locals: [...locals.values()], roots: [...roots].filter((r) => !ownParams.has(r)) };
}

export async function inlineScopeDecoderCalls(code: string, sandbox: SandboxEval, opts: { minCalls?: number; params?: string[]; skipArrays?: boolean } = {}): Promise<ScopeDecoderResult> {
  const t0 = performance.now();
  const decoders: ScopeDecoderReport[] = [];
  const definitions = { used: 0, impure: 0 };
  const done = (out: string, error?: string): ScopeDecoderResult => ({ code: out, changed: out !== code, decoders, definitions, ms: Math.round(performance.now() - t0), ...(error ? { error } : {}) });
  if (!isSafeToParse(code)) return done(code, 'input nests too deeply for safe parsing');
  let ast: t.File;
  try {
    ast = parse(code, { sourceType: 'script', errorRecovery: true, allowReturnOutsideFunction: true, allowAwaitOutsideFunction: true });
  } catch (e) {
    return done(code, `parse failed: ${(e as Error).message.slice(0, 200)}`);
  }

  const sites: Site[] = [];
  const defs = new Map<string, Def[]>();
  const localDecls = new Map<string, NodePath<t.FunctionDeclaration>>();
  const keyUses = new Map<string, { reads: { start: number; end: number; index: number }[]; escaped: boolean }>();
  const localDefs = new Map<string, Def | null>();
  /** Every write to a scope key, in any form (=, op=, ++/--, destructuring, delete, bare writes inside with). */
  const writes = new Map<string, number>();
  const bareWrites = new Set<string>(); // property names written as bare identifiers inside `with`
  // The original loop kept as the fallback of an unflattened argument-fed machine (`if (__jsa_entryN === v) {...}
  // else { <original loop> }`) only runs for entry states never seen in the code: its copies of definitions are not
  // counted as competing definitions or writes.
  const inFallback = (p: NodePath): boolean => !!p.findParent((q) => {
    if (!q.isBlockStatement() || q.key !== 'alternate') return false;
    const ifp = q.parentPath;
    return !!ifp?.isIfStatement() && ifp.node.test.type === 'BinaryExpression' && ifp.node.test.left.type === 'Identifier' && /^__jsa_entry\d+$/.test(ifp.node.test.left.name);
  });
  const countWrite = (target: t.Node): void => {
    if (target.type === 'MemberExpression') {
      const k = scopeKey(memberPath(target));
      if (k) writes.set(k, (writes.get(k) ?? 0) + 1);
    } else if (target.type === 'ArrayPattern') target.elements.forEach((e) => e && countWrite(e));
    else if (target.type === 'ObjectPattern') target.properties.forEach((q) => countWrite(q.type === 'RestElement' ? q.argument : q.value));
    else if (target.type === 'AssignmentPattern') countWrite(target.left);
    else if (target.type === 'RestElement') countWrite(target.argument);
  };
  let programScope: NodePath['scope'] | undefined;
  traverse(ast, {
    Program(p: NodePath<t.Program>) {
      programScope = p.scope;
    },
    CallExpression(p: NodePath<t.CallExpression>) {
      // Local decoder functions (js-confuser string concealing: `__p_X_STR_7(1205, 5)` declared inside an entry).
      if (p.node.callee.type === 'Identifier' && p.node.arguments.length) {
        const b = p.scope.getBinding(p.node.callee.name);
        // Re-declarations with identical source (unflattening copies a function into several branches) are not
        // reassignments; anything else is.
        const sameDecls = (bb: NonNullable<typeof b>) => bb.constantViolations.every((v) => v.isFunctionDeclaration() && v.toString() === bb.path.toString());
        if (b && b.kind === 'hoisted' && b.path.isFunctionDeclaration() && !b.scope.path.isProgram() && sameDecls(b)) {
          const args = literalArgs(code, p.node.arguments);
          if (args !== null) {
            const key = `local:${p.node.callee.name}@${b.path.node.start}`;
            localDecls.set(key, b.path as NodePath<t.FunctionDeclaration>);
            sites.push({ start: p.node.start!, end: p.node.end!, key, args });
          }
        }
        return;
      }
      let callee: t.Node = p.node.callee;
      if (callee.type === 'SequenceExpression' && callee.expressions.length === 2 && callee.expressions[0]!.type === 'NumericLiteral') callee = callee.expressions[1]!;
      const key = scopeKey(memberPath(callee));
      if (!key || !p.node.arguments.length) return;
      const args = literalArgs(code, p.node.arguments);
      if (args !== null) sites.push({ start: p.node.start!, end: p.node.end!, key, args });
    },
    MemberExpression(p: NodePath<t.MemberExpression>) {
      // Uses of scope keys, for constant literal arrays: `X.S.P[3]` and `X.S.P.length` are reads; anything else (an
      // element write, a method call, passing the array on) may mutate it.
      if (p.node.computed && p.node.property.type !== 'StringLiteral') return;
      const key = scopeKey(memberPath(p.node));
      if (!key) return;
      const parent = p.parentPath;
      const u = keyUses.get(key) ?? { reads: [], escaped: false };
      keyUses.set(key, u);
      if (parent?.isAssignmentExpression() && p.key === 'left') return; // a write: counted separately
      if (parent?.isMemberExpression() && p.key === 'object') {
        const prop = parent.node.property;
        const target = parent.parentPath;
        const written = (target?.isAssignmentExpression() && parent.key === 'left') || target?.isUpdateExpression() || (target?.isUnaryExpression() && target.node.operator === 'delete');
        if (parent.node.computed && prop.type === 'NumericLiteral' && !written) { u.reads.push({ start: parent.node.start!, end: parent.node.end!, index: prop.value }); return; }
        // A read with a computed index (`T[S[5] + 3]`) cannot be inlined, but it does not mutate the array either.
        if (parent.node.computed && !written) return;
        if (!parent.node.computed && prop.type === 'Identifier' && prop.name === 'length' && !written) return;
        // A deeper scope key (`X.S.P.Q`) is a different key, not a use of S.P's value.
        if (!parent.node.computed && scopeKey(memberPath(parent.node))) return;
      }
      u.escaped = true;
    },
    UpdateExpression(p: NodePath<t.UpdateExpression>) {
      if (!inFallback(p)) countWrite(p.node.argument);
    },
    UnaryExpression(p: NodePath<t.UnaryExpression>) {
      if (p.node.operator === 'delete' && !inFallback(p)) countWrite(p.node.argument);
    },
    AssignmentExpression(p: NodePath<t.AssignmentExpression>) {
      if (inFallback(p)) return;
      countWrite(p.node.left);
      if (p.node.left.type === 'Identifier' && p.findParent((q) => q.isWithStatement())) bareWrites.add(p.node.left.name);
      if (p.node.operator !== '=') return;
      const path = memberPath(p.node.left);
      const key = scopeKey(path);
      if (!key) return;
      // Defined in a function whose first parameter is the root (so the root can be bound in the environment).
      const fn = p.getFunctionParent();
      if (!fn) return;
      const params = fn.node.params.map(paramName);
      const root = path!.split('.')[0]!;
      if (params[0] !== root || params.some((x) => x === null)) return;
      const deps = resolveDeps(p, fn);
      const list = defs.get(key) ?? [];
      const r = p.node.right;
      const lits = r.type === 'ArrayExpression' && tableElements(code, r.elements);
      list.push({ key, scope: key.split('.')[0]!, code: code.slice(p.node.start!, p.node.end!), start: p.node.start!, fnParams: params as string[], root,
        rhsIsFunction: t.isFunction(p.node.right), ...deps, ...(lits ? { literalArray: lits } : {}) });
      defs.set(key, list);
    },
  });
  if (!programScope) return done(code);
  // One definition: every copy (unflattening duplicates code across entry functions) has the same text AND resolves
  // its dependencies the same way, and nothing else ever writes the key.
  const single = (k: string): Def | undefined => {
    if (k.startsWith('local:')) return localDef(k) ?? undefined;
    const d = defs.get(k);
    if (!d) return undefined;
    const sig = (x: Def) => JSON.stringify([x.code, x.program, x.bad, [...x.locals].sort(), [...x.roots].sort()]);
    if (new Set(d.map(sig)).size !== 1) return undefined;
    if ((writes.get(k) ?? 0) !== d.length) return undefined;
    if (bareWrites.has(k.split('.').at(-1)!)) return undefined;
    return d[0];
  };
  const whyNotSingle = (k: string): string => {
    if (k.startsWith('local:')) return 'local function is not inside a function whose parameters can be bound';
    const d = defs.get(k);
    if (!d) return 'no definition found';
    if ((writes.get(k) ?? 0) !== d.length || bareWrites.has(k.split('.').at(-1)!)) return 'also written elsewhere (not a constant definition)';
    return 'defined more than once';
  };

  // A local decoder as a definition: its declaration inside its enclosing function's parameter bindings, exported to
  // the environment root so the calls can reach it.
  function localDef(k: string): Def | null {
    if (localDefs.has(k)) return localDefs.get(k)!;
    const decl = localDecls.get(k)!;
    const fn = decl.parentPath.getFunctionParent();
    const params = fn?.node.params.map(paramName);
    let d: Def | null = null;
    if (fn && params && params.every((x) => x !== null)) {
      const name = decl.node.id!.name;
      d = { key: k, scope: '', code: `${decl.toString()}\n__jsa_root.__jsa_locals[${JSON.stringify(k)}] = ${name}`, start: decl.node.start!,
        fnParams: params as string[], root: params[0] as string, rhsIsFunction: true, ...resolveDeps(decl, fn) };
    }
    localDefs.set(k, d);
    return d;
  }


  // Constant literal arrays in scope objects (js-confuser duplicate-literals removal): inline their constant-index
  // reads, then run the decoder phase on the result (decoder arguments often come from these tables).
  if (!opts.skipArrays) {
    const arrEdits: { start: number; end: number; text: string }[] = [];
    let arrays = 0;
    for (const [k, u] of keyUses) {
      const d = single(k);
      if (!d?.literalArray || u.escaped || !u.reads.length) continue;
      arrays++;
      for (const r of u.reads) if (r.index >= 0 && r.index < d.literalArray.length && Number.isInteger(r.index)) arrEdits.push({ start: r.start, end: r.end, text: d.literalArray[r.index]! });
    }
    // Program-level `var T = [literals]` tables, same rules (Babel tracks reassignments as constant violations).
    for (const [name, b] of Object.entries(programScope!.bindings as Record<string, Binding>)) {
      const decl = b.path.node;
      if (!['var', 'let', 'const'].includes(b.kind) || !b.constant || decl.type !== 'VariableDeclarator' || decl.init?.type !== 'ArrayExpression') continue;
      const lits = tableElements(code, decl.init.elements);
      if (!lits) continue;
      const reads: { start: number; end: number; index: number }[] = [];
      let escaped = false;
      for (const ref of b.referencePaths) {
        const parent = ref.parentPath;
        const target = parent?.parentPath;
        const written = !!parent && ((target?.isAssignmentExpression() && parent.key === 'left') || target?.isUpdateExpression() || (target?.isUnaryExpression() && target.node.operator === 'delete'));
        if (parent?.isMemberExpression() && ref.key === 'object' && !written) {
          const prop = parent.node.property;
          if (parent.node.computed && prop.type === 'NumericLiteral') { reads.push({ start: parent.node.start!, end: parent.node.end!, index: prop.value }); continue; }
          if (parent.node.computed || (prop.type === 'Identifier' && prop.name === 'length')) continue;
        }
        escaped = true;
        break;
      }
      if (escaped || !reads.length) continue;
      arrays++;
      void name;
      for (const r of reads) if (Number.isInteger(r.index) && r.index >= 0 && r.index < lits.length) arrEdits.push({ start: r.start, end: r.end, text: lits[r.index]! });
    }
    if (arrEdits.length) {
      arrEdits.sort((a, b) => b.start - a.start);
      let out = code;
      let floor = Infinity;
      for (const e of arrEdits) {
        if (e.end > floor) continue;
        out = out.slice(0, e.start) + e.text + out.slice(e.end);
        floor = e.start;
      }
      const next = await inlineScopeDecoderCalls(out, sandbox, { ...opts, skipArrays: true });
      return {
        ...next,
        code: next.code,
        changed: true,
        decoders: [{ key: '(constant literal arrays)', calls: arrEdits.length, distinct: arrays, inlined: arrEdits.length, reason: `${arrEdits.length} reads of ${arrays} constant array(s) inlined` }, ...next.decoders],
        ms: Math.round(performance.now() - t0),
      };
    }
  }

  // Candidate decoders: enough literal calls and one definition (identical duplicates from unflattening count as one).
  const byKey = new Map<string, Site[]>();
  for (const s of sites) byKey.set(s.key, [...(byKey.get(s.key) ?? []), s]);
  // A single literal call qualifies: unflattening gives every function its own copy, and the purity gate plus the
  // two-order check make inlining exact constant folding. At most 200 candidates per run (cost).
  const candidates = [...byKey].filter(([, s]) => s.length >= (opts.minCalls ?? 1)).sort((a, b) => b[1].length - a[1].length).slice(0, 200);
  if (!candidates.length) return done(code);
  // Per decoder, a demand-driven environment: its definition, the program functions it references, the scope
  // properties those read (`X.W3uGLN5.t9j44p`), their definitions, ... until nothing new is needed.
  const isProgramBinding = (n: string) => programScope!.hasOwnBinding(n);
  const builder = createSliceBuilder(code, opts.params ?? []);
  if ('error' in builder) return done(code, builder.error);
  // Member chains of any length (`X.S.a["b"].P.slice`): every prefix below the root that is a defined key.
  const chainRe = /[\w$]+(?:\.[\w$]+|\["[\w$]+"\])+/g;
  const keysIn = (src: string): string[] => {
    const out = new Set<string>();
    for (const m of src.matchAll(chainRe)) {
      const parts = m[0].replace(/\["([\w$]+)"\]/g, '.$1').split('.').slice(1);
      for (let n = 2; n <= parts.length; n++) {
        const k = parts.slice(0, n).join('.');
        if (defs.has(k)) out.add(k);
      }
    }
    return [...out];
  };
  const defInfo = new Map<Def, { program: string[]; bad: string[]; globalAccessor: boolean }>();
  const info = (d: Def) => {
    let i = defInfo.get(d);
    if (!i) {
      const bad = d.bad;
      const free = [...d.program, ...bad];
      // A function whose only impurity is reaching the global object, and that visibly returns it: a get-global
      // helper. It is not run; the environment uses a function returning safe builtins instead. With js-confuser's
      // `pack`, one alternative reads the global through the packed Function's parameter (`return P.g`), so the
      // layer's own parameters may appear too.
      const layerParams = new Set(opts.params ?? []);
      const globalAccessor = d.rhsIsFunction && bad.length > 0 && bad.every((n) => GLOBAL_ACCESS.has(n) || layerParams.has(n)) &&
        bad.some((n) => GLOBAL_ACCESS.has(n)) && /return (globalThis|global|window|this|new Function)/.test(d.code);
      i = { program: globalAccessor ? [] : free.filter(isProgramBinding), bad: globalAccessor ? [] : bad, globalAccessor };
      defInfo.set(d, i);
    }
    return i;
  };
  const envCode = (d: Def): string => (info(d).globalAccessor
    ? `${d.code.slice(0, d.code.indexOf('=')).trim()} = function () { return __jsa_safe_global; }`
    : d.code);
  const environment = (key: string): { defs: Def[]; slice: { code: string; statements: number }; scopes: Set<string>; skipped: string[] } | string => {
    const want = [key];
    const skipped: string[] = [];
    const seenKeys = new Set<string>();
    const names = new Set<string>();
    const used: Def[] = [];
    let sliceCode = '';
    let statements = 0;
    for (let round = 0; want.length && round < 50; round++) {
      while (want.length) {
        const k = want.pop()!;
        if (seenKeys.has(k)) continue;
        seenKeys.add(k);
        const d = single(k);
        if (!d) continue; // assigned at runtime elsewhere or ambiguous: a call that needs it simply fails
        const i = info(d);
        if (i.bad.length) {
          if (k === key) return `definition is impure (${i.bad.slice(0, 6).join(', ')})`;
          skipped.push(`${k} (${i.bad.slice(0, 4).join(', ')})`);
          continue; // an impure helper property: leave it out; calls that need it fail and are not inlined
        }
        used.push(d);
        i.program.forEach((n) => names.add(n));
        keysIn([d.code, ...d.locals].join('\n')).forEach((x) => want.push(x));
      }
      const sl = builder([...names]);
      if (sl.impure.length) return `not run: needed program code is impure (${sl.impure.slice(0, 6).join(', ')})`;
      sliceCode = sl.code;
      statements = sl.statements;
      keysIn(sliceCode).forEach((x) => { if (!seenKeys.has(x)) want.push(x); });
    }
    used.sort((a, b) => a.start - b.start);
    // Container objects to create: every key's parent path (scope objects, possibly nested).
    const container = (k: string) => k.split('.').slice(0, -1).join('.');
    const scopes = new Set(used.filter((d) => !d.key.startsWith('local:')).map((d) => container(d.key)));
    for (const d of used) keysIn([d.code, ...d.locals].join('\n')).forEach((k) => scopes.add(container(k)));
    keysIn(sliceCode).forEach((k) => scopes.add(container(k)));
    return { defs: used, slice: { code: sliceCode, statements }, scopes, skipped };
  };

  const edits: { start: number; end: number; text: string }[] = [];
  for (const [key, ss] of candidates) {
    const rep: ScopeDecoderReport = { key, calls: ss.length, distinct: 0, inlined: 0, reason: '' };
    decoders.push(rep);
    if (!single(key)) { rep.reason = whyNotSingle(key); continue; }
    const env = environment(key);
    if (typeof env === 'string') { rep.reason = env; if (/impure/.test(env)) definitions.impure++; continue; }
    definitions.used = Math.max(definitions.used, env.defs.length);
    const distinct = [...new Set(ss.map((s) => s.args))];
    rep.distinct = distinct.length;
    const callee = key.startsWith('local:')
      ? `__jsa_root.__jsa_locals[${JSON.stringify(key)}]`
      : `__jsa_root${key.split('.').map((x) => `[${JSON.stringify(x)}]`).join('')}`;
    let firstError = '';
    const containers = [...env.scopes].filter(Boolean).map((c) => JSON.stringify(c.split('.')));
    const rootObj = `(function () { var r = { "__jsa_locals": {} }; [${containers.join(', ')}].forEach(function (ps) { var o = r; for (var i = 0; i < ps.length; i++) o = o[ps[i]] = o[ps[i]] || {}; }); return r; })()`;
    const defsCode = env.defs.map((d) => `try { (function (${d.fnParams.join(', ')}) { ${d.roots.map((r) => `var ${r} = __jsa_root;`).join(' ')}${info(d).globalAccessor ? '' : d.locals.join('\n')}\n${envCode(d)}; })(__jsa_root); } catch (_) {}`).join('\n');
    const replaced = env.defs.filter((d) => info(d).globalAccessor).map((d) => d.key);
    const evaluate = async (order: string[]): Promise<Map<string, string | null> | string> => {
      const calls = order.map((a) => `(function(){try{var v=(0, ${callee})(${a});var y=typeof v;return y==='string'||y==='number'||y==='boolean'?[v]:{err:'returned '+y}}catch(e){return {err:String(e&&e.message||e).slice(0,160)}}})()`);
      const script = `(function(){\n${env.slice.code}\n;var __jsa_safe_global = ${SAFE_GLOBAL};\nvar __jsa_root = ${rootObj};\n${defsCode}\nreturn [${calls.join(',\n')}];\n})()`;
      const impure = slicePurity(script).filter((n) => !PURE_GLOBALS.has(n));
      if (impure.length) return `not run: environment is impure (${impure.slice(0, 6).join(', ')})`;
      let values: unknown;
      try {
        values = await sandbox(script);
      } catch (e) {
        return `evaluation failed: ${(e as Error).message.slice(0, 200)}`;
      }
      if (!Array.isArray(values) || values.length !== order.length) return 'evaluation returned no result list';
      const m = new Map<string, string | null>();
      order.forEach((a, i) => {
        const v = values[i];
        if (!firstError && v && typeof v === 'object' && !Array.isArray(v)) firstError = String((v as { err?: unknown }).err);
        m.set(a, Array.isArray(v) && v.length === 1 ? formatLiteral(v[0]) : null);
      });
      return m;
    };
    const fwd = await evaluate(distinct);
    if (typeof fwd === 'string') { rep.reason = fwd; continue; }
    const rev = await evaluate([...distinct].reverse());
    if (typeof rev === 'string') { rep.reason = `reverse-order ${rev}`; continue; }
    if (distinct.some((a) => fwd.get(a) !== rev.get(a))) { rep.reason = 'not inlined: order-dependent results'; continue; }
    for (const s of ss) {
      const lit = fwd.get(s.args);
      if (lit) { edits.push({ start: s.start, end: s.end, text: lit }); rep.inlined++; }
    }
    rep.reason = `${[...fwd.values()].filter(Boolean).length}/${distinct.length} distinct calls gave primitives (environment: ${env.defs.length} definitions, ${env.slice.statements} program statements)${firstError ? `; first failure: ${firstError}` : ''}${env.skipped.length ? `; impure helpers left out: ${env.skipped.slice(0, 4).join('; ')}` : ''}${replaced.length ? `; global accessor(s) ${replaced.join(', ')} replaced by safe builtins` : ''}`;
  }

  if (!edits.length) return done(code);
  edits.sort((a, b) => b.start - a.start);
  let out = code;
  let floor = Infinity;
  for (const e of edits) {
    if (e.end > floor) continue; // nested inside an already replaced call
    out = out.slice(0, e.start) + e.text + out.slice(e.end);
    floor = e.start;
  }
  return done(out);
}
