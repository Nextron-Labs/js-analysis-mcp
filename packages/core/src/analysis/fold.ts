// Tiny constant folding for captures and IOC extraction. Purely static: never evaluates sample code.

// oxc-parser ESTree nodes; kept loose on purpose (the AST is mutated in place by the walk).
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type AstNode = { type: string; start: number; end: number; [key: string]: any };

export const SENTINEL = '\u0001';
const IDENT_RE = /^[A-Za-z_$][\w$]*$/;
const MAX_FOLD = 1 << 20; // do not build strings > 1 MiB

export function isNode(v: unknown): v is AstNode {
  return typeof v === 'object' && v !== null && typeof (v as { type?: unknown }).type === 'string';
}

export function isStringLiteral(n: unknown): n is AstNode & { value: string } {
  return isNode(n) && n.type === 'Literal' && typeof n.value === 'string';
}

/** Constant string/number value of a literal-ish node (no recursion: the walk folds bottom-up). */
export function constValue(n: AstNode | null | undefined): string | number | undefined {
  if (!n) return undefined;
  if (n.type === 'Literal') {
    if (typeof n.value === 'string') return n.value;
    if (typeof n.value === 'number') return n.value;
    return undefined;
  }
  if (n.type === 'TemplateLiteral' && n.expressions.length === 0) {
    const q = n.quasis[0];
    return typeof q?.value?.cooked === 'string' ? q.value.cooked : undefined;
  }
  if (n.type === 'UnaryExpression' && n.operator === '-' && n.argument?.type === 'Literal' && typeof n.argument.value === 'number') {
    return -n.argument.value;
  }
  return undefined;
}

export function propName(member: AstNode): string | undefined {
  const p = member.property;
  if (!p) return undefined;
  if (!member.computed && p.type === 'Identifier') return p.name;
  if (p.type === 'Literal' && (typeof p.value === 'string' || typeof p.value === 'number')) return String(p.value);
  return undefined;
}

/** `a.b.c` for identifier/member chains with static property names, else undefined. */
export function staticName(n: AstNode | null | undefined, depth = 0): string | undefined {
  if (!n || depth > 12) return undefined;
  if (n.type === 'Identifier') return n.name;
  if (n.type === 'ThisExpression') return 'this';
  if (n.type === 'MemberExpression') {
    const obj = staticName(n.object, depth + 1);
    const p = propName(n);
    if (obj === undefined || p === undefined) return undefined;
    return `${obj}.${p}`;
  }
  if (n.type === 'ChainExpression') return staticName(n.expression, depth + 1);
  return undefined;
}

/**
 * Fold one node whose children were already folded. Returns the constant string or undefined.
 * Handles: `+` of constants (at least one string), template literal without expressions,
 * String.fromCharCode(<numbers>), [<strings>].join(<string>), "str".concat(<strings>).
 */
export function foldNode(n: AstNode): string | undefined {
  switch (n.type) {
    case 'Literal':
      return typeof n.value === 'string' ? n.value : undefined;
    case 'TemplateLiteral': {
      const v = constValue(n);
      return typeof v === 'string' ? v : undefined;
    }
    case 'BinaryExpression': {
      if (n.operator !== '+') return undefined;
      const l = constValue(n.left);
      const r = constValue(n.right);
      if (l === undefined || r === undefined) return undefined;
      if (typeof l !== 'string' && typeof r !== 'string') return undefined;
      const s = String(l) + String(r);
      return s.length <= MAX_FOLD ? s : undefined;
    }
    case 'CallExpression': {
      const callee = n.callee;
      if (callee?.type !== 'MemberExpression') return undefined;
      const name = propName(callee);
      if (name === 'fromCharCode' && staticName(callee.object)?.endsWith('String')) {
        if (n.arguments.length === 0) return undefined;
        let s = '';
        for (const a of n.arguments) {
          const v = constValue(a);
          if (typeof v !== 'number' || !Number.isInteger(v) || v < 0 || v > 0xffff) return undefined;
          s += String.fromCharCode(v);
        }
        return s;
      }
      if (name === 'join' && callee.object?.type === 'ArrayExpression' && n.arguments.length <= 1) {
        const sep = n.arguments.length ? constValue(n.arguments[0]) : ',';
        if (typeof sep !== 'string') return undefined;
        const parts: string[] = [];
        for (const e of callee.object.elements) {
          const v = constValue(e);
          if (v === undefined) return undefined;
          parts.push(String(v));
        }
        const s = parts.join(sep);
        return s.length <= MAX_FOLD ? s : undefined;
      }
      if (name === 'concat' && typeof constValue(callee.object) === 'string') {
        let s = constValue(callee.object) as string;
        for (const a of n.arguments) {
          const v = constValue(a);
          if (v === undefined) return undefined;
          s += String(v);
        }
        return s.length <= MAX_FOLD ? s : undefined;
      }
      return undefined;
    }
    default:
      return undefined;
  }
}

/** True when `s` can be written as a non-computed property name. */
export function isIdentName(s: string): boolean {
  return IDENT_RE.test(s);
}

/**
 * Partial fold of a `+` chain: constant parts are kept, unknown operands become SENTINEL.
 * Returns undefined when the chain has no constant string part.
 */
export function partialFold(n: AstNode, sym?: (x: AstNode) => string | undefined, depth = 0): string | undefined {
  const parts: string[] = [];
  let hasConst = false;
  const visit = (x: AstNode, d: number): void => {
    if (d > 200) {
      parts.push(SENTINEL);
      return;
    }
    if (x.type === 'BinaryExpression' && x.operator === '+') {
      visit(x.left, d + 1);
      visit(x.right, d + 1);
      return;
    }
    const v = constValue(x);
    if (typeof v === 'string') {
      hasConst = true;
      parts.push(v);
      return;
    }
    if (x.type === 'TemplateLiteral') {
      hasConst = true;
      x.quasis.forEach((q: AstNode, i: number) => {
        parts.push(q.value?.cooked ?? '');
        if (i < x.expressions.length) parts.push(SENTINEL);
      });
      return;
    }
    if (typeof v === 'number') {
      parts.push(String(v));
      return;
    }
    const s = sym?.(x);
    if (s !== undefined) {
      hasConst = true;
      parts.push(s);
      return;
    }
    parts.push(SENTINEL);
  };
  visit(n, depth);
  if (!hasConst) return undefined;
  // eslint-disable-next-line no-control-regex
  const s = parts.join('').replace(/\u0001+/g, SENTINEL);
  return s.length <= MAX_FOLD ? s : undefined;
}
