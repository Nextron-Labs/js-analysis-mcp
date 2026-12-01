// Key candidates: string literals used as XOR keys (`x ^ key.charCodeAt(i % n)`) or crypto keys (createDecipheriv).
import { type AstNode, propName, staticName } from './fold.ts';
import type { Bindings } from './resolve.ts';

const MIN_KEY = 4;
const MAX_KEY = 64;
const CRYPTO_KEY_FNS = new Set(['createDecipheriv', 'createCipheriv', 'createHmac']);

/** Collect sites during the walk; resolve after the walk when all bindings are known. */
export class KeyCollector {
  private xorSites: AstNode[] = [];
  private cryptoSites: AstNode[] = [];

  visit(n: AstNode): void {
    if ((n.type === 'BinaryExpression' && n.operator === '^') || (n.type === 'AssignmentExpression' && n.operator === '^=')) {
      if (this.xorSites.length < 5000) this.xorSites.push(n);
    } else if (n.type === 'CallExpression' && n.callee?.type === 'MemberExpression') {
      const p = propName(n.callee);
      if (p && CRYPTO_KEY_FNS.has(p) && n.arguments.length >= 2) this.cryptoSites.push(n);
    }
  }

  resolve(b: Bindings): string[] {
    const keys = new Set<string>();
    const add = (s: unknown, min = MIN_KEY): void => {
      if (typeof s === 'string' && s.length >= min && s.length <= MAX_KEY && !/^\s*$/.test(s)) keys.add(s);
    };
    for (const site of this.xorSites) {
      const operands = site.type === 'BinaryExpression' ? [site.left, site.right] : [site.left, site.right];
      for (const op of operands) {
        for (const t of b.resolve(op)) {
          const src = keySource(t);
          if (!src) continue;
          for (const v of b.resolve(src.obj)) {
            if (v.type === 'Literal') add(v.value, src.modulo ? MIN_KEY : 8);
          }
        }
      }
    }
    for (const call of this.cryptoSites) {
      for (const v of b.resolve(call.arguments[1])) {
        if (v.type === 'Literal') add(v.value, 8);
        else if (v.type === 'CallExpression' && v.callee?.type === 'MemberExpression' && propName(v.callee) === 'from' && staticName(v.callee.object)?.endsWith('Buffer')) {
          for (const w of b.resolve(v.arguments[0])) if (w.type === 'Literal') add(w.value, 8);
        }
      }
    }
    return [...keys];
  }
}

/** `key.charCodeAt(i % n)` / `key[i % n]` → { obj: key, modulo }. */
function keySource(t: AstNode): { obj: AstNode; modulo: boolean } | undefined {
  if (t.type === 'CallExpression' && t.callee?.type === 'MemberExpression' && propName(t.callee) === 'charCodeAt') {
    return { obj: t.callee.object, modulo: hasModulo(t.arguments[0]) };
  }
  if (t.type === 'MemberExpression' && t.computed && hasModulo(t.property)) return { obj: t.object, modulo: true };
  return undefined;
}

function hasModulo(n: AstNode | undefined): boolean {
  return !!n && n.type === 'BinaryExpression' && n.operator === '%';
}
