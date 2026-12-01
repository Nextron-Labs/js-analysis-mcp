// Light, scope-approximate value resolution (identifier -> declarator init / parameter -> call-site argument).
// Static only. Function scopes are exact; let/const block scopes are approximated by their function scope.
import { type AstNode, propName } from './fold.ts';

const SCOPE_TYPES = new Set(['Program', 'FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression']);
const MAX_DEPTH = 6;
const MAX_FANOUT = 16;

export function parentOf(n: AstNode): AstNode | undefined {
  return n._p as AstNode | undefined;
}

export function isScope(n: AstNode): boolean {
  return SCOPE_TYPES.has(n.type);
}

function paramName(p: AstNode | null | undefined): string | undefined {
  if (!p) return undefined;
  if (p.type === 'Identifier') return p.name;
  if (p.type === 'AssignmentPattern' && p.left?.type === 'Identifier') return p.left.name;
  return undefined;
}

export class Bindings {
  readonly decls = new Map<string, { scope: AstNode; init: AstNode | null }[]>();
  readonly assigns = new Map<string, AstNode[]>();
  readonly fnNames = new Map<AstNode, string[]>();
  readonly calls = new Map<string, AstNode[]>();

  private push<K, V>(m: Map<K, V[]>, k: K, v: V): void {
    const a = m.get(k);
    if (a) a.push(v);
    else m.set(k, [v]);
  }

  /** Record what a node contributes. Called once per node (pre- or post-order), with `scope` = enclosing function/Program. */
  record(n: AstNode, scope: AstNode): void {
    switch (n.type) {
      case 'VariableDeclarator':
        if (n.id?.type === 'Identifier') {
          this.push(this.decls, n.id.name, { scope, init: n.init ?? null });
          if (n.init && isScope(n.init)) this.push(this.fnNames, n.init, n.id.name);
        }
        break;
      case 'FunctionDeclaration':
        if (n.id?.name) {
          this.push(this.fnNames, n, n.id.name);
          // the function name is bound in the enclosing scope
          this.push(this.decls, n.id.name, { scope, init: n });
        }
        break;
      case 'AssignmentExpression':
        if (n.operator === '=') {
          if (n.left?.type === 'Identifier') {
            this.push(this.assigns, n.left.name, n.right);
            if (isScope(n.right)) this.push(this.fnNames, n.right, n.left.name);
          } else if (n.left?.type === 'MemberExpression' && isScope(n.right)) {
            const p = propName(n.left);
            if (p) this.push(this.fnNames, n.right, '.' + p);
          }
        }
        break;
      case 'Property':
      case 'MethodDefinition':
        if (n.value && isScope(n.value)) {
          const k = n.key?.type === 'Identifier' && !n.computed ? n.key.name : n.key?.type === 'Literal' ? String(n.key.value) : undefined;
          if (k) this.push(this.fnNames, n.value, '.' + k);
        }
        break;
      case 'CallExpression':
      case 'NewExpression': {
        const c = n.callee;
        if (c?.type === 'Identifier') this.push(this.calls, c.name, n);
        else if (c?.type === 'MemberExpression') {
          const p = propName(c);
          if (p) this.push(this.calls, '.' + p, n);
        }
        break;
      }
    }
  }

  enclosingScope(n: AstNode): AstNode | undefined {
    let p = parentOf(n);
    while (p && !isScope(p)) p = parentOf(p);
    return p;
  }

  /** Call-site arguments at index `i` for function node `fn` (named calls + IIFE). */
  argsFor(fn: AstNode, i: number): AstNode[] {
    const out: AstNode[] = [];
    const parent = parentOf(fn);
    if (parent && (parent.type === 'CallExpression' || parent.type === 'NewExpression') && parent.callee === fn) {
      const a = parent.arguments[i];
      if (a && a.type !== 'SpreadElement') out.push(a);
    }
    for (const name of this.fnNames.get(fn) ?? []) {
      const calls = this.calls.get(name) ?? [];
      if (calls.length > MAX_FANOUT) continue;
      for (const c of calls) {
        const a = c.arguments[i];
        if (a && a.type !== 'SpreadElement') out.push(a);
      }
    }
    return out.slice(0, MAX_FANOUT);
  }

  /**
   * Follow identifiers to the expressions they may hold. Returns terminal nodes (unresolvable identifiers are
   * returned as themselves).
   */
  resolve(n: AstNode, depth = 0, seen: Set<AstNode> = new Set()): AstNode[] {
    if (depth > MAX_DEPTH || seen.has(n)) return [];
    seen.add(n);
    if (n.type === 'ChainExpression') return this.resolve(n.expression, depth, seen);
    if (n.type !== 'Identifier') return [n];
    const name: string = n.name;
    let scope = this.enclosingScope(n);
    while (scope) {
      const ds = this.decls.get(name)?.filter((d) => d.scope === scope);
      if (ds?.length) {
        const out: AstNode[] = [];
        for (const d of ds.slice(0, MAX_FANOUT)) {
          if (d.init) out.push(...this.resolve(d.init, depth + 1, seen));
        }
        if (ds.some((d) => !d.init)) for (const a of (this.assigns.get(name) ?? []).slice(0, 4)) out.push(...this.resolve(a, depth + 1, seen));
        return out.length ? out : [n];
      }
      if (scope.type !== 'Program') {
        const idx = (scope.params as AstNode[] | undefined)?.findIndex((p) => paramName(p) === name) ?? -1;
        if (idx >= 0) {
          const out: AstNode[] = [];
          for (const a of this.argsFor(scope, idx)) out.push(...this.resolve(a, depth + 1, seen));
          return out.length ? out : [n];
        }
      }
      scope = this.enclosingScope(scope);
    }
    const as = this.assigns.get(name);
    if (as && as.length <= 4) {
      const out: AstNode[] = [];
      for (const a of as) out.push(...this.resolve(a, depth + 1, seen));
      if (out.length) return out;
    }
    return [n];
  }
}
