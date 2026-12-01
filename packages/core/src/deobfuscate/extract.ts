// Static extraction of code passed as a literal string to a code-compiling sink: Function(...), new Function(...),
// x.constructor("..."), eval("..."), setTimeout/setInterval("..."), document.write("<script>..."), execScript("...").
// Runs on deobfuscated text (decoder results and merged strings are literals by then). Nothing is executed.
// This is how nested layers inside *captured* bodies are found, since those are never run (stop-after-capture).
import { parse } from '@babel/parser';
import traverseModule from '@babel/traverse';
import type { NodePath } from '@babel/traverse';
import type * as t from '@babel/types';
import { isSafeToParse } from '../oxc-safe.ts';
import type { CapturedBody } from '../types.ts';

type TraverseFn = typeof traverseModule.default;
const traverse: TraverseFn =
  (traverseModule as unknown as { default?: TraverseFn }).default ?? (traverseModule as unknown as TraverseFn);

export interface StaticBody extends CapturedBody {
  /** Where in the parent code the sink call is (UTF-16 offsets). */
  start: number;
  end: number;
  sink: string; // e.g. 'Function', 'eval', 'setTimeout', 'x.constructor', 'document.write'
}

/** Minimum body length worth a layer (shorter literals are usually feature tests like Function("return this")). */
const MIN_BODY = 40;

/** Literal string value of a node: string literal, template without expressions, or a `+` chain of those. */
function literalString(node: t.Node | null | undefined): string | null {
  if (!node) return null;
  if (node.type === 'StringLiteral') return node.value;
  if (node.type === 'TemplateLiteral' && node.expressions.length === 0) return node.quasis.map((q) => q.value.cooked ?? q.value.raw).join('');
  if (node.type === 'BinaryExpression' && node.operator === '+') {
    const l = literalString(node.left as t.Node);
    const r = l === null ? null : literalString(node.right);
    return l !== null && r !== null ? l + r : null;
  }
  return null;
}

function memberName(node: t.Node): string | null {
  if (node.type === 'Identifier') return node.name;
  if (node.type === 'MemberExpression') {
    const obj = memberName(node.object);
    const prop = node.computed ? literalString(node.property) : node.property.type === 'Identifier' ? node.property.name : null;
    return prop === null ? null : obj === null ? `?.${prop}` : `${obj}.${prop}`;
  }
  return null;
}

/** Script bodies inside HTML written with document.write. */
function scriptsInHtml(html: string): string[] {
  const out: string[] = [];
  for (const m of html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script\s*>/gi)) if (m[1]!.trim()) out.push(m[1]!);
  return out;
}

export function extractStaticBodies(code: string): StaticBody[] {
  if (!/Function|eval|constructor|set(?:Timeout|Interval)|write|execScript/.test(code) || !isSafeToParse(code)) return [];
  let ast: ReturnType<typeof parse>;
  try {
    ast = parse(code, { sourceType: 'script', errorRecovery: true, allowReturnOutsideFunction: true, allowAwaitOutsideFunction: true });
  } catch {
    return [];
  }
  const out: StaticBody[] = [];
  const add = (kind: CapturedBody['kind'], sink: string, args: string[], body: string, node: t.Node) => {
    if (body.trim().length < MIN_BODY) return;
    out.push({ kind, args, body, executed: false, reason: `static: literal argument of ${sink}()`, sink, start: node.start!, end: node.end! });
  };
  const visit = (path: NodePath<t.CallExpression> | NodePath<t.NewExpression>) => {
    const { callee } = path.node;
    const args = path.node.arguments;
    const name = memberName(callee as t.Node);
    if (!name) return;
    const last = name.split('.').pop()!;
    const unshadowed = (id: string) => !path.scope.hasBinding(id, true);
    // Function("a", "b", "body") / new Function(...) / x.constructor("body") / (async function(){}).constructor(...)
    if ((name === 'Function' && unshadowed('Function')) || last === 'constructor' || name === 'window.Function' || name === 'globalThis.Function') {
      const lits = args.map((a) => literalString(a as t.Node));
      if (!lits.length || lits.some((l) => l === null)) return;
      add('unwrap-function', name, (lits as string[]).slice(0, -1), lits[lits.length - 1]!, path.node);
      return;
    }
    if (path.isNewExpression()) return;
    const first = literalString(args[0] as t.Node);
    if (first === null) return;
    if ((name === 'eval' && unshadowed('eval')) || /^(window|globalThis|self|this)\.eval$/.test(name) || last === 'execScript') {
      add('unwrap-eval', name, [], first, path.node);
    } else if ((last === 'setTimeout' || last === 'setInterval') && (name === last ? unshadowed(last) : true)) {
      add('unwrap-timer', name, [], first, path.node);
    } else if (/(^|\.)document\.write(ln)?$/.test(name)) {
      for (const s of scriptsInHtml(first)) add('unwrap-write', name, [], s, path.node);
    }
  };
  traverse(ast, { CallExpression: visit, NewExpression: visit });
  return out;
}
