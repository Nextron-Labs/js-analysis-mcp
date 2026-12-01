// Constant evaluation over a state vector (static; JS semantics for primitives).
import type * as t from '@babel/types';

export type Val = number | string | boolean | null | undefined | bigint;
export const UNKNOWN: unique symbol = Symbol('unknown');
export type Res = Val | typeof UNKNOWN;

/**
 * How the state is stored:
 * - 'params': the state is a list of variables (JS-Confuser generators: `function* g(a, b, c, scope = {})`).
 * - 'array':  the state is one array variable, indexed with constants (`P[15]`), dispatched on its sum.
 */
export interface StateModel {
  kind: 'params' | 'array';
  /** params: the state variable names (vector order); array: [arrayName]. */
  names: string[];
  /** array model: number of elements. */
  length?: number;
  /** array model: names of helper functions verified to return the sum of their array argument. */
  sumHelpers?: Set<string>;
  /**
   * Objects of known shape at entry (from parameter defaults such as `scope = { a: {} }`): path -> own keys.
   * A property of such an object that the machine never wrote is `undefined`.
   */
  knownObjects?: Map<string, Set<string>>;
}

/** State vector plus auxiliary constants: property paths (`scope.a.b`) assigned constant numbers by the machine. */
/** aux value null = written with something non-constant (unknown). */
export type State = number[] & { aux?: Map<string, number | null> };

export function cloneState(st: State): State {
  const c = st.slice() as State;
  if (st.aux?.size) c.aux = new Map(st.aux);
  return c;
}

/** `a.b["c"]` -> "a.b.c" for member chains of identifiers / string keys; null otherwise. */
export function memberPath(n: t.Node): string | null {
  if (n.type === 'Identifier') return n.name;
  if (n.type !== 'MemberExpression') return null;
  const o = memberPath(n.object);
  if (o === null) return null;
  if (!n.computed && n.property.type === 'Identifier') return `${o}.${n.property.name}`;
  if (n.computed && n.property.type === 'StringLiteral') return `${o}.${n.property.value}`;
  return null;
}

export class Evaluator {
  readonly model: StateModel;
  private readonly index: Map<string, number>;
  /**
   * Property-path values (auxiliary state, known object shapes) are only trusted while evaluating case labels:
   * JS-Confuser hides labels behind them, but using them for `if` conditions would be unsafe (aliasing, calls).
   */
  auxEnabled = false;

  constructor(model: StateModel) {
    this.model = model;
    this.index = new Map(model.kind === 'params' ? model.names.map((n, i) => [n, i]) : []);
  }

  /** Index into the state vector when `node` is a state reference (assumes the name is not shadowed here). */
  stateIndex(node: t.Node, state: number[]): number | null {
    if (this.model.kind === 'params') {
      return node.type === 'Identifier' ? this.index.get(node.name) ?? null : null;
    }
    // The state array is a variable (`S[3]`) or a property path (`scope.Q.st[3]`, argument-fed machines).
    if (node.type !== 'MemberExpression' || !node.computed || memberPath(node.object) !== this.model.names[0]) return null;
    const k = this.eval(node.property as t.Expression, state);
    return typeof k === 'number' && Number.isInteger(k) && k >= 0 && k < state.length ? k : null;
  }

  /** Value of a property path from auxiliary state / known object shapes. */
  lookupPath(p: string, state: State): Res {
    const aux = state.aux;
    if (aux?.has(p)) return aux.get(p) ?? UNKNOWN;
    const parts = p.split('.');
    for (let i = parts.length - 1; i > 0; i--) {
      const prefix = parts.slice(0, i).join('.');
      if (aux?.has(prefix)) return UNKNOWN; // the containing object was replaced
      const keys = this.model.knownObjects?.get(prefix);
      if (keys) return i === parts.length - 1 && !keys.has(parts[i]!) ? undefined : UNKNOWN;
    }
    return UNKNOWN;
  }

  eval(node: t.Node | null | undefined, state: number[]): Res {
    if (!node) return UNKNOWN;
    switch (node.type) {
      case 'NumericLiteral':
      case 'StringLiteral':
      case 'BooleanLiteral':
        return node.value;
      case 'NullLiteral':
        return null;
      case 'Identifier': {
        if (node.name === 'undefined') return undefined;
        if (node.name === 'NaN') return NaN;
        if (node.name === 'Infinity') return Infinity;
        const i = this.stateIndex(node, state);
        return i === null ? UNKNOWN : state[i];
      }
      case 'MemberExpression': {
        const i = this.stateIndex(node, state);
        if (i !== null) return state[i];
        if (!this.auxEnabled) return UNKNOWN;
        const p = memberPath(node);
        return p === null ? UNKNOWN : this.lookupPath(p, state as State);
      }
      case 'ParenthesizedExpression':
        return this.eval(node.expression, state);
      case 'UnaryExpression': {
        if (node.operator === 'void') return this.eval(node.argument, state) === UNKNOWN ? UNKNOWN : undefined;
        const v = this.eval(node.argument, state);
        if (v === UNKNOWN) return UNKNOWN;
        switch (node.operator) {
          case '-': return typeof v === 'bigint' ? -v : -(v as number);
          case '+': return typeof v === 'bigint' ? UNKNOWN : +(v as number);
          case '!': return !v;
          case '~': return typeof v === 'bigint' ? ~v : ~(v as number);
          case 'typeof': return typeof v;
          default: return UNKNOWN;
        }
      }
      case 'BinaryExpression': {
        if (node.left.type === 'PrivateName') return UNKNOWN;
        const a = this.eval(node.left, state);
        if (a === UNKNOWN) return UNKNOWN;
        const b = this.eval(node.right, state);
        if (b === UNKNOWN) return UNKNOWN;
        return binary(node.operator, a, b);
      }
      case 'LogicalExpression': {
        const a = this.eval(node.left, state);
        if (a === UNKNOWN) return UNKNOWN;
        if (node.operator === '&&') return a ? this.eval(node.right, state) : a;
        if (node.operator === '||') return a ? a : this.eval(node.right, state);
        return a ?? this.eval(node.right, state);
      }
      case 'ConditionalExpression': {
        const c = this.eval(node.test, state);
        if (c === UNKNOWN) return UNKNOWN;
        return this.eval(c ? node.consequent : node.alternate, state);
      }
      case 'SequenceExpression': {
        let last: Res = undefined;
        for (const e of node.expressions) if ((last = this.eval(e, state)) === UNKNOWN) return UNKNOWN;
        return last;
      }
      case 'CallExpression': {
        // sumHelper(stateArray)
        const m = this.model;
        if (m.kind === 'array' && node.callee.type === 'Identifier' && m.sumHelpers?.has(node.callee.name) && node.arguments.length === 1) {
          const a = node.arguments[0]!;
          if (memberPath(a) === m.names[0]) return state.reduce((s, x) => s + x, 0);
        }
        return UNKNOWN;
      }
      default:
        return UNKNOWN;
    }
  }
}

export function forgetPath(aux: Map<string, number | null>, p: string, value: number | null): void {
  for (const k of [...aux.keys()]) if (k.startsWith(`${p}.`)) aux.delete(k);
  aux.set(p, value);
}

function binary(op: string, a: Val, b: Val): Res {
  try {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const x = a as any, y = b as any;
    switch (op) {
      case '+': return x + y;
      case '-': return x - y;
      case '*': return x * y;
      case '/': return x / y;
      case '%': return x % y;
      case '**': return x ** y;
      case '|': return x | y;
      case '&': return x & y;
      case '^': return x ^ y;
      case '<<': return x << y;
      case '>>': return x >> y;
      case '>>>': return x >>> y;
      case '==': return x == y;
      case '!=': return x != y;
      case '===': return x === y;
      case '!==': return x !== y;
      case '<': return x < y;
      case '<=': return x <= y;
      case '>': return x > y;
      case '>=': return x >= y;
      default: return UNKNOWN;
    }
  } catch {
    return UNKNOWN; // e.g. mixing BigInt and Number
  }
}

/** Apply a compound assignment operator to a numeric state value. */
export function applyAssign(op: string, cur: number, v: Val): number | null {
  if (typeof v !== 'number' && typeof v !== 'boolean') return null;
  const r = op === '=' ? v : binary(op.slice(0, -1), cur, v);
  return typeof r === 'number' ? r : typeof r === 'boolean' ? Number(r) : null;
}
