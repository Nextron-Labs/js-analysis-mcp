// Symbolic execution of a flattened state machine from a concrete entry state -> control-flow graph.
// Static only: case bodies are walked as syntax; only state arithmetic (numbers) is evaluated.
import * as t from '@babel/types';
import { applyAssign, cloneState, Evaluator, forgetPath, memberPath, UNKNOWN, type State } from './evaluate.ts';

export class Bail extends Error {}

export interface Machine {
  name: string;
  fn: t.Function;
  model: Evaluator['model'];
  /** The while loop and its dispatch expression; `end` is the exit value of the while test. */
  loop: t.WhileStatement;
  discriminant: t.Expression;
  end: number;
  switchStmt: t.SwitchStatement;
  /** `with (obj) switch ...` wrapper object, if any (JS-Confuser scope objects). */
  withObject?: t.Expression;
  /** Program-level no-op functions used to wrap expression sequences (`xnX1ux(a, b, c)`). */
  noopFns: Set<string>;
}

export interface CfgNode {
  key: string;
  state: number[];
  caseIndex: number;
  body: t.Statement[];
}

export interface Cfg {
  entry: string;
  nodes: Map<string, CfgNode>;
}

export const GOTO = '__jsa_goto';
export const EXIT = 'exit';

export function gotoStmt(key: string): t.Statement {
  return t.expressionStatement(t.callExpression(t.identifier(GOTO), [t.stringLiteral(key)]));
}
export function gotoTarget(s: t.Statement): string | null {
  if (s.type !== 'ExpressionStatement' || s.expression.type !== 'CallExpression') return null;
  const c = s.expression;
  return c.callee.type === 'Identifier' && c.callee.name === GOTO && c.arguments[0]?.type === 'StringLiteral' ? c.arguments[0].value : null;
}

export const stateKey = (s: State): string => s.join(',') + (s.aux?.size ? `|${[...s.aux].sort((a, b) => (a[0] < b[0] ? -1 : 1)).map(([k, v]) => `${k}=${v}`).join(';')}` : '');

export function numberLiteral(v: number): t.Expression {
  if (Number.isNaN(v)) return t.identifier('NaN');
  if (!Number.isFinite(v)) return v > 0 ? t.identifier('Infinity') : t.unaryExpression('-', t.identifier('Infinity'));
  return v < 0 || Object.is(v, -0) ? t.unaryExpression('-', t.numericLiteral(-v)) : t.numericLiteral(v);
}

/** Names bound directly in a function (params, var/function/let/const/class declarations, own name), not in nested functions. */
function boundNames(fn: t.Function): Set<string> {
  const out = new Set<string>();
  const pat = (p: t.Node | null | undefined): void => {
    if (!p) return;
    switch (p.type) {
      case 'Identifier': out.add(p.name); break;
      case 'AssignmentPattern': pat(p.left); break;
      case 'RestElement': pat(p.argument); break;
      case 'ArrayPattern': p.elements.forEach((e) => pat(e)); break;
      case 'ObjectPattern': p.properties.forEach((q) => pat(q.type === 'RestElement' ? q : q.value)); break;
      default: break;
    }
  };
  fn.params.forEach((p) => pat(p));
  if ((fn.type === 'FunctionExpression' || fn.type === 'FunctionDeclaration') && fn.id) out.add(fn.id.name);
  const visit = (n: t.Node | null | undefined): void => {
    if (!n || typeof n !== 'object') return;
    if (t.isFunction(n)) {
      if (n.type === 'FunctionDeclaration' && n.id) out.add(n.id.name);
      return;
    }
    if (n.type === 'VariableDeclarator') pat(n.id);
    if (n.type === 'ClassDeclaration' && n.id) out.add(n.id.name);
    if (n.type === 'CatchClause') pat(n.param);
    for (const k of t.VISITOR_KEYS[n.type] ?? []) {
      const c = (n as unknown as Record<string, unknown>)[k];
      if (Array.isArray(c)) c.forEach((x) => visit(x as t.Node));
      else visit(c as t.Node);
    }
  };
  if (fn.body.type === 'BlockStatement') visit(fn.body);
  return out;
}

export interface ExecOptions {
  maxNodes?: number;
  maxStatements?: number;
  /** Rewrites calls into the machine (array model: `fn(STATE, ...rest)` -> `fn__eK(...rest)`); null = leave as is. */
  rewriteCall?: (call: t.CallExpression) => t.Expression | null;
}

export class Executor {
  readonly m: Machine;
  readonly ev: Evaluator;
  private readonly stateNames: Set<string>;
  private readonly opts: ExecOptions;
  private emitted = 0;
  /** Evaluator without state: folds literal-only expressions. */
  private readonly constEval = new Evaluator({ kind: 'params', names: [] });

  /** State the machine writes (params: names; array: indices, or 'all' when an index is computed). */
  private readonly mutable: Set<string | number> | 'all';

  constructor(m: Machine, opts: ExecOptions = {}) {
    this.m = m;
    this.ev = new Evaluator(m.model);
    this.stateNames = new Set(m.model.kind === 'array' ? [m.model.names[0]!.split('.')[0]!] : m.model.names);
    this.opts = opts;
    const mut = new Set<string | number>();
    let all = false;
    this.scan(m.switchStmt, new Set(), (n, shadow) => {
      if (n.type !== 'AssignmentExpression' && n.type !== 'UpdateExpression') return;
      const target = n.type === 'AssignmentExpression' ? n.left : n.argument;
      if (!this.isStateTarget(target, shadow)) return;
      if (target.type === 'Identifier') mut.add(target.name);
      else if (target.type === 'MemberExpression' && target.property.type === 'NumericLiteral') mut.add(target.property.value);
      else all = true;
    });
    this.mutable = all ? 'all' : mut;
  }

  private isMutable(node: t.Node, st: number[]): boolean {
    if (this.mutable === 'all') return true;
    if (node.type === 'Identifier') return this.mutable.has(node.name);
    const k = this.ev.stateIndex(node, st);
    return k === null || this.mutable.has(k);
  }

  /** Build the CFG reachable from `entry`. Throws Bail when the machine leaves the supported shape. */
  run(entry: State): Cfg {
    const nodes = new Map<string, CfgNode>();
    const work: State[] = [entry];
    const entryKey = this.dispatchKey(entry);
    while (work.length) {
      const st = work.pop()!;
      const key = stateKey(st);
      if (nodes.has(key) || key === EXIT) continue;
      if (nodes.size >= (this.opts.maxNodes ?? 20000)) throw new Bail(`more than ${this.opts.maxNodes ?? 20000} states`);
      const idx = this.dispatch(st);
      const stmts = this.m.switchStmt.cases.slice(idx).flatMap((c) => c.consequent);
      const succ: State[] = [];
      const body = this.walk(stmts, 0, cloneState(st), succ);
      nodes.set(key, { key, state: st, caseIndex: idx, body });
      for (const s of succ) if (!nodes.has(stateKey(s))) work.push(s);
    }
    return { entry: entryKey, nodes };
  }

  /** Key of the node a transition to `st` leads to (EXIT when the loop condition ends it). */
  dispatchKey(st: number[]): string {
    const d = this.ev.eval(this.m.discriminant, st);
    if (d === UNKNOWN) throw new Bail('dispatch value not computable');
    return d === this.m.end ? EXIT : stateKey(st);
  }

  private dispatch(st: number[]): number {
    const d = this.ev.eval(this.m.discriminant, st);
    if (d === UNKNOWN) throw new Bail('dispatch value not computable');
    let def = -1;
    this.ev.auxEnabled = true;
    try {
      for (const [i, c] of this.m.switchStmt.cases.entries()) {
        if (!c.test) { def = i; continue; }
        const v = this.ev.eval(c.test, st);
        if (v === UNKNOWN) throw new Bail(`case label not computable: ${c.test.type}`);
        if (v === d) return i;
      }
    } finally {
      this.ev.auxEnabled = false;
    }
    if (def < 0) throw new Bail(`no case for dispatch value ${String(d)} (endless loop)`);
    return def;
  }

  /** Forget auxiliary values of every property path written anywhere inside `node` (loops, calls, nested code). */
  private invalidate(node: t.Node, st: State): void {
    if (!st.aux?.size) return;
    const visit = (n: t.Node): void => {
      if (!n || typeof n !== 'object') return;
      if (n.type === 'AssignmentExpression' || n.type === 'UpdateExpression') {
        const target = n.type === 'AssignmentExpression' ? n.left : n.argument;
        const p = memberPath(target);
        if (p !== null) forgetPath(st.aux!, p, null);
        // Inside `with (obj)`, a bare `x = ...` may write obj.x: forget every tracked path ending in that name.
        if (target.type === 'Identifier' && this.m.withObject) {
          for (const k of [...st.aux!.keys()]) if (k.endsWith(`.${target.name}`)) forgetPath(st.aux!, k, null);
        }
        if (target.type === 'ArrayPattern' || target.type === 'ObjectPattern') this.patternPaths(target).forEach((q) => forgetPath(st.aux!, q, null));
      }
      for (const k of t.VISITOR_KEYS[n.type] ?? []) {
        const c = (n as unknown as Record<string, unknown>)[k];
        if (Array.isArray(c)) c.forEach((x) => x && visit(x as t.Node));
        else if (c) visit(c as t.Node);
      }
    };
    visit(node);
  }

  private patternPaths(p: t.Node, out: string[] = []): string[] {
    const mp = memberPath(p);
    if (mp !== null && p.type === 'MemberExpression') out.push(mp);
    else if (p.type === 'ArrayPattern') p.elements.forEach((e) => e && this.patternPaths(e, out));
    else if (p.type === 'ObjectPattern') p.properties.forEach((q) => this.patternPaths(q.type === 'RestElement' ? q.argument : q.value, out));
    else if (p.type === 'AssignmentPattern') this.patternPaths(p.left, out);
    else if (p.type === 'RestElement') this.patternPaths(p.argument, out);
    return out;
  }

  private goto(st: State, succ: State[]): t.Statement {
    const key = this.dispatchKey(st);
    if (key !== EXIT) succ.push(cloneState(st));
    return gotoStmt(key);
  }

  /** Walk statements of one dispatch iteration; the result always ends in a terminator (goto/return/throw). */
  private walk(stmts: t.Statement[], i: number, st: number[], succ: number[][]): t.Statement[] {
    const r = this.seq(stmts.slice(i), st, succ);
    if (r.open) r.out.push(this.goto(st, succ)); // fell off the end of the switch: the while loop dispatches again
    return r.out;
  }

  /**
   * Walk a statement list. `open` = control can fall off its end (no break/continue/return/throw reached); `st` then
   * holds the state at that point. If-branches that both fall through with the same state are merged, so the code
   * after an `if` is emitted once.
   */
  private seq(stmts: t.Statement[], st: number[], succ: number[][]): { out: t.Statement[]; open: boolean } {
    const out: t.Statement[] = [];
    for (let i = 0; i < stmts.length; i++) {
      if (++this.emitted > (this.opts.maxStatements ?? 400000)) throw new Bail('too much code (branch duplication)');
      const s = stmts[i]!;
      switch (s.type) {
        case 'EmptyStatement':
          continue;
        case 'BlockStatement': {
          const r = this.seq([...s.body, ...stmts.slice(i + 1)], st, succ);
          return { out: [...out, ...r.out], open: r.open };
        }
        case 'BreakStatement':
        case 'ContinueStatement':
          if (s.label) throw new Bail(`labelled ${s.type}`);
          out.push(this.goto(st, succ));
          return { out, open: false };
        case 'ReturnStatement':
        case 'ThrowStatement':
          if (this.writesState(s)) throw new Bail('state update inside return/throw');
          out.push(this.subst(s, st) as t.Statement);
          return { out, open: false };
        case 'IfStatement': {
          if (this.writesState(s.test)) throw new Bail('state update inside if test');
          const rest = stmts.slice(i + 1);
          const c = this.ev.eval(s.test, st);
          if (c !== UNKNOWN) {
            // Opaque predicate: only the taken branch exists.
            const taken = c ? s.consequent : s.alternate;
            const r = this.seq(taken ? [taken, ...rest] : rest, st, succ);
            return { out: [...out, ...r.out], open: r.open };
          }
          const test = this.subst(s.test, st) as t.Expression;
          const stThen = cloneState(st);
          const stElse = cloneState(st);
          const a = this.seq([s.consequent], stThen, succ);
          const b = this.seq(s.alternate ? [s.alternate] : [], stElse, succ);
          const same = a.open && b.open && stateKey(stThen) === stateKey(stElse);
          if (!a.open && !b.open) {
            out.push(t.ifStatement(test, t.blockStatement(a.out), t.blockStatement(b.out)));
            return { out, open: false };
          }
          if (same || !a.open || !b.open) {
            // Exactly one path (or two identical ones) continues after the if: emit the rest once.
            out.push(t.ifStatement(test, t.blockStatement(a.out), b.out.length ? t.blockStatement(b.out) : null));
            const cont = a.open ? stThen : stElse;
            for (let k = 0; k < st.length; k++) st[k] = cont[k]!;
            (st as State).aux = cont.aux;
            continue;
          }
          // Both branches continue with different states: the rest has to be walked once per branch.
          const stA = cloneState(st);
          const stB = cloneState(st);
          const ra = this.seq([s.consequent, ...rest], stA, succ);
          const rb = this.seq(s.alternate ? [s.alternate, ...rest] : rest, stB, succ);
          if (ra.open) ra.out.push(this.goto(stA, succ));
          if (rb.open) rb.out.push(this.goto(stB, succ));
          out.push(t.ifStatement(test, t.blockStatement(ra.out), t.blockStatement(rb.out)));
          return { out, open: false };
        }
        case 'ExpressionStatement':
          for (const e of this.expr(s.expression, st)) out.push(t.expressionStatement(e));
          continue;
        default:
          if (this.writesState(s)) throw new Bail(`state update inside ${s.type}`);
          if (this.escapes(s)) throw new Bail(`break/continue out of ${s.type}`);
          out.push(this.subst(s, st) as t.Statement);
          this.invalidate(s, st as State);
          continue;
      }
    }
    return { out, open: true };
  }

  /** Split an expression into output expressions, applying state updates in evaluation order. */
  private expr(e: t.Expression, st: number[]): t.Expression[] {
    if (e.type === 'CallExpression' && e.callee.type === 'Identifier' && this.m.noopFns.has(e.callee.name)) {
      if (e.arguments.some((a) => a.type === 'SpreadElement' || a.type === 'ArgumentPlaceholder')) throw new Bail('spread in no-op wrapper');
      return (e.arguments as t.Expression[]).flatMap((a) => this.expr(a, st));
    }
    if (e.type === 'SequenceExpression') return e.expressions.flatMap((x) => this.expr(x, st));
    if (e.type === 'AssignmentExpression') {
      const k = this.ev.stateIndex(e.left, st);
      if (k !== null) {
        if (this.writesState(e.right)) throw new Bail('nested state update');
        const v = this.ev.eval(e.right, st);
        if (v === UNKNOWN) throw new Bail('state update depends on non-constant values');
        const r = applyAssign(e.operator, st[k]!, v);
        if (r === null) throw new Bail(`unsupported state update ${e.operator}`);
        st[k] = r;
        return [];
      }
    }
    if (e.type === 'AssignmentExpression' && e.left.type === 'MemberExpression') {
      // Constant written to a property path (JS-Confuser hides case labels behind scope-object properties):
      // remember it as auxiliary state; any other write to that path (or a prefix of it) forgets it.
      const p = memberPath(e.left);
      if (p !== null && !this.writesState(e.right)) {
        const v = e.operator === '=' ? this.ev.eval(e.right, st) : UNKNOWN;
        forgetPath(((st as State).aux ??= new Map()), p, typeof v === 'number' ? v : null);
        return [this.subst(e, st) as t.Expression];
      }
    }
    if (e.type === 'AssignmentExpression' && e.operator === '=' && e.left.type === 'ArrayPattern' && !this.writesState(e)) {
      // `[a.x, a.y] = [1, 2]`: same bookkeeping per element.
      const aux = ((st as State).aux ??= new Map());
      const right = e.right.type === 'ArrayExpression' ? e.right.elements : [];
      e.left.elements.forEach((el, i) => {
        const p = el ? memberPath(el) : null;
        if (p === null) return;
        const r = right[i];
        const v = r && r.type !== 'SpreadElement' ? this.ev.eval(r, st) : UNKNOWN;
        forgetPath(aux, p, typeof v === 'number' ? v : null);
      });
      return [this.subst(e, st) as t.Expression];
    }
    if (e.type === 'UpdateExpression') {
      const k = this.ev.stateIndex(e.argument, st);
      if (k !== null) {
        st[k] = st[k]! + (e.operator === '++' ? 1 : -1);
        return [];
      }
    }
    if (this.writesState(e)) throw new Bail(`state update inside ${e.type}`);
    const out = this.subst(e, st) as t.Expression;
    this.invalidate(e, st as State);
    return [out];
  }

  /** Does `node` read or write the state (outside functions that shadow it)? */
  readsState(node: t.Node): boolean {
    let found = false;
    this.scan(node, new Set(), (n, shadow) => {
      if (found) return;
      if (this.m.model.kind === 'params' && n.type === 'Identifier' && this.stateNames.has(n.name) && !shadow.has(n.name)) found = true;
      if (this.m.model.kind === 'array' && memberPath(n) === this.m.model.names[0] && !shadow.has(this.stateRoot)) found = true;
    });
    return found;
  }

  /** Does `node` write a state variable (outside functions that shadow it)? */
  writesState(node: t.Node): boolean {
    let found = false;
    this.scan(node, new Set(), (n, shadow) => {
      if (n.type === 'AssignmentExpression' || n.type === 'UpdateExpression') {
        const target = n.type === 'AssignmentExpression' ? n.left : n.argument;
        if (this.isStateTarget(target, shadow)) found = true;
      }
    });
    return found;
  }

  private isStateTarget(target: t.Node, shadow: Set<string>): boolean {
    if (this.m.model.kind === 'params') return target.type === 'Identifier' && this.stateNames.has(target.name) && !shadow.has(target.name);
    if (shadow.has(this.stateRoot)) return false;
    // An element of the state array, or the state array itself being replaced.
    return (target.type === 'MemberExpression' && memberPath(target.object) === this.m.model.names[0]) || memberPath(target) === this.m.model.names[0];
  }

  /** Root identifier of the state (array model): `S` or the scope root of `scope.Q.st`. */
  private get stateRoot(): string {
    return this.m.model.names[0]!.split('.')[0]!;
  }

  /** break/continue without label that would leave a nested statement towards our switch/while. */
  private escapes(node: t.Node): boolean {
    let found = false;
    const visit = (n: t.Node, inLoop: boolean, inSwitch: boolean): void => {
      if (found || !n || typeof n !== 'object' || t.isFunction(n)) return;
      if (n.type === 'BreakStatement' && (n.label || (!inLoop && !inSwitch))) found = true;
      if (n.type === 'ContinueStatement' && (n.label || !inLoop)) found = true;
      const loop = inLoop || t.isLoop(n);
      const sw = inSwitch || n.type === 'SwitchStatement';
      for (const k of t.VISITOR_KEYS[n.type] ?? []) {
        const c = (n as unknown as Record<string, unknown>)[k];
        if (Array.isArray(c)) c.forEach((x) => x && visit(x as t.Node, loop, sw));
        else if (c) visit(c as t.Node, loop, sw);
      }
    };
    visit(node, false, false);
    return found;
  }

  /** Walk with shadowing: names bound by a nested function hide the state names inside it. */
  private scan(node: t.Node, shadow: Set<string>, fn: (n: t.Node, shadow: Set<string>) => void): void {
    if (!node || typeof node !== 'object') return;
    let sh = shadow;
    if (t.isFunction(node)) {
      const b = boundNames(node);
      const hidden = [...this.stateNames].filter((n) => b.has(n));
      if (hidden.length) sh = new Set([...shadow, ...hidden]);
    }
    fn(node, sh);
    for (const k of t.VISITOR_KEYS[node.type] ?? []) {
      const c = (node as unknown as Record<string, unknown>)[k];
      if (Array.isArray(c)) c.forEach((x) => x && this.scan(x as t.Node, sh, fn));
      else if (c) this.scan(c as t.Node, sh, fn);
    }
  }

  /** Deep copy with state reads replaced by their current values (and machine calls rewritten). */
  subst(node: t.Node, st: number[], shadow: Set<string> = new Set()): t.Node {
    const m = this.m.model;
    // Inside a nested function a state read happens when the function is *called*; if the machine changes that
    // state later, the value is not known statically: refuse instead of guessing.
    const closureRead = (n: t.Node, inFn: boolean) => {
      if (inFn && this.isMutable(n, st)) throw new Bail('a closure reads state that the machine changes later');
    };
    const copy = (n: t.Node, sh: Set<string>, inFn = false): t.Node => {
      if (t.isFunction(n)) {
        inFn = true;
        const b = boundNames(n);
        const hidden = [...this.stateNames].filter((x) => b.has(x));
        if (hidden.length) sh = new Set([...sh, ...hidden]);
      }
      if (m.kind === 'params' && n.type === 'Identifier' && this.stateNames.has(n.name) && !sh.has(n.name)) {
        closureRead(n, inFn);
        return numberLiteral(st[this.ev.stateIndex(n, st)!]!);
      }
      if (m.kind === 'array' && !sh.has(this.stateRoot)) {
        if (n.type === 'MemberExpression') {
          const k = this.ev.stateIndex(n, st);
          if (k !== null) {
            closureRead(n, inFn);
            return numberLiteral(st[k]!);
          }
        }
        if (memberPath(n) === m.names[0] && (n.type === 'Identifier' || n.type === 'MemberExpression')) {
          if (inFn && this.mutable !== 'all' && this.mutable.size) throw new Bail('a closure captures the state array');
          return t.arrayExpression(st.map(numberLiteral)); // snapshot of the state
        }
      }
      if (n.type === 'CallExpression' && this.opts.rewriteCall) {
        const r = this.opts.rewriteCall(n);
        if (r) return copy(r, sh, inFn);
      }
      const out: Record<string, unknown> = { ...n };
      for (const k of ['leadingComments', 'trailingComments', 'innerComments', 'loc', 'start', 'end', 'extra']) delete out[k];
      for (const k of t.VISITOR_KEYS[n.type] ?? []) {
        const c = (n as unknown as Record<string, unknown>)[k];
        if (Array.isArray(c)) out[k] = c.map((x) => (x ? copy(x as t.Node, sh, inFn) : x));
        else if (c && typeof c === 'object') {
          // Non-computed property names and object keys are not variable references.
          const isName = (k === 'property' && (n.type === 'MemberExpression' || n.type === 'OptionalMemberExpression') && !n.computed) ||
            (k === 'key' && (n.type === 'ObjectProperty' || n.type === 'ObjectMethod' || n.type === 'ClassMethod' || n.type === 'ClassProperty') && !(n as t.ObjectProperty).computed);
          out[k] = isName ? t.cloneNode(c as t.Node, true, true) : copy(c as t.Node, sh, inFn);
        }
      }
      if (n.type === 'ObjectProperty' && n.shorthand) {
        const v = out['value'] as t.Node;
        if (v.type !== 'Identifier' || v.name !== (n.key as t.Identifier).name) out['shorthand'] = false;
      }
      // Fold arithmetic that became constant (`P[57] + 202946` -> `-123 + 202946` -> `202823`), so decoder calls get
      // literal arguments.
      if (n.type === 'BinaryExpression' || n.type === 'UnaryExpression' || n.type === 'LogicalExpression' || n.type === 'ConditionalExpression') {
        const v = this.constEval.eval(out as unknown as t.Expression, []);
        if (typeof v === 'number') return numberLiteral(v);
        if (typeof v === 'string' && v.length < 10000) return t.stringLiteral(v);
        if (typeof v === 'boolean' && n.type !== 'UnaryExpression') return t.booleanLiteral(v);
      }
      return out as unknown as t.Node;
    };
    return copy(node, shadow);
  }
}
