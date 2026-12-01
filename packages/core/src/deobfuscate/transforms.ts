// Agent-driven source edits, applied by text position so formatting and comments are preserved. Static only.
import { parse } from '@babel/parser';
import traverseModule from '@babel/traverse';
import type { Binding, NodePath } from '@babel/traverse';
import type * as t from '@babel/types';
import { isSafeToParse } from '../oxc-safe.ts';

type TraverseFn = typeof traverseModule.default;
const traverse: TraverseFn =
  (traverseModule as unknown as { default?: TraverseFn }).default ?? (traverseModule as unknown as TraverseFn);

const IDENT = /^[A-Za-z_$][\w$]*$/;
const RESERVED = new Set(('break case catch class const continue debugger default delete do else enum export extends false finally for function if ' +
  'import in instanceof new null return super switch this throw true try typeof var void while with yield let static implements interface ' +
  'package private protected public await arguments eval').split(' '));

export type TransformResult = { code: string; changed: number; detail: string } | { error: string };

function lineOf(code: string, offset: number): number {
  let n = 1;
  for (let i = code.indexOf('\n'); i !== -1 && i < offset; i = code.indexOf('\n', i + 1)) n++;
  return n;
}

/**
 * Rename a binding (declaration + every reference and assignment), scope-aware. When several bindings share the name,
 * `line` (1-based line of the declaration) picks one; without it the call fails and lists the candidates.
 */
export function renameBinding(code: string, from: string, to: string, line?: number): TransformResult {
  if (!IDENT.test(to) || RESERVED.has(to)) return { error: `invalid new name ${JSON.stringify(to)}` };
  if (!isSafeToParse(code)) return { error: 'input nests too deeply for safe parsing' };
  let ast: ReturnType<typeof parse>;
  try {
    ast = parse(code, { sourceType: 'script', errorRecovery: true, allowReturnOutsideFunction: true, allowAwaitOutsideFunction: true });
  } catch (e) {
    return { error: `parse failed: ${(e as Error).message.slice(0, 200)}` };
  }
  const found: Binding[] = [];
  const seen = new Set<Binding>();
  traverse(ast, {
    Scopable(p: NodePath<t.Scopable>) {
      const b = p.scope.getOwnBinding(from);
      if (b && !seen.has(b)) { seen.add(b); found.push(b); }
    },
  });
  if (!found.length) return { error: `no binding named ${from}` };
  let chosen = found;
  if (line !== undefined) chosen = found.filter((b) => lineOf(code, b.identifier.start!) === line);
  if (chosen.length !== 1) {
    const lines = found.map((b) => lineOf(code, b.identifier.start!)).join(', ');
    if (line !== undefined && chosen.length > 1) return { error: `${chosen.length} bindings named ${from} declared on line ${line}` };
    return { error: `${found.length} bindings named ${from} (declared on lines ${lines}); pass line to pick one` };
  }
  const b = chosen[0]!;
  if (b.scope.hasBinding(to, true) && b.scope.getBinding(to) !== b) return { error: `${to} is already bound in that scope` };
  // Every identifier that resolves to this binding: declaration(s), references and assignment targets.
  // Shorthand properties (`{ x }`, `var { x } = o`) become `x: newName` so the property name is unchanged.
  const ids = new Map<number, { start: number; end: number; shorthand: boolean }>();
  traverse(ast, {
    Identifier(p: NodePath<t.Identifier>) {
      if (p.node.name !== from || p.scope.getBinding(from) !== b) return;
      const parent = p.parentPath;
      const isPropKey = parent?.isObjectProperty() && p.key === 'key' && !(parent.node as t.ObjectProperty).computed;
      const isMemberProp = (parent?.isMemberExpression() || parent?.isOptionalMemberExpression()) && p.key === 'property' && !(parent.node as t.MemberExpression).computed;
      if (isMemberProp) return;
      const shorthand = !!parent?.isObjectProperty() && (parent.node as t.ObjectProperty).shorthand;
      if (isPropKey && !shorthand) return;
      ids.set(p.node.start!, { start: p.node.start!, end: p.node.end!, shorthand });
    },
  });
  let out = code;
  for (const e of [...ids.values()].sort((x, y) => y.start - x.start)) {
    out = out.slice(0, e.start) + (e.shorthand ? `${from}: ${to}` : to) + out.slice(e.end);
  }
  return { code: out, changed: ids.size, detail: `renamed ${from} -> ${to} at ${ids.size} site(s) (declared line ${lineOf(code, b.identifier.start!)})` };
}

/** Exact text replacement (agent-supplied, e.g. replacing a decoded expression with its literal). */
export function replaceText(code: string, find: string, replace: string, expected?: number): TransformResult {
  if (!find) return { error: 'find must not be empty' };
  const count = code.split(find).length - 1;
  if (!count) return { error: 'text not found' };
  if (expected !== undefined && count !== expected) return { error: `found ${count} occurrence(s), expected ${expected}` };
  return { code: code.split(find).join(replace), changed: count, detail: `replaced ${count} occurrence(s)` };
}
