// Static purity check for dynamically compiled bodies (stop-after-capture policy). Host side, parse-only: the body is
// NEVER executed here. A body is pure when every free (global) identifier it references is a safe builtin.
import { parse } from '@babel/parser';
import traverseModule from '@babel/traverse';
import type { NodePath } from '@babel/traverse';
import type * as t from '@babel/types';

// @babel/traverse is CommonJS with `exports.default`; under Node ESM the default import is the exports object.
type TraverseFn = typeof traverseModule.default;
const traverse: TraverseFn =
  (traverseModule as unknown as { default?: TraverseFn }).default ?? (traverseModule as unknown as TraverseFn);

/** Free identifiers a captured body may reference and still be allowed to run. No Date, no eval/Function, no host APIs. */
export const PURE_GLOBALS: ReadonlySet<string> = new Set([
  'String', 'Number', 'Math', 'Array', 'Object', 'JSON', 'Boolean', 'RegExp', 'Symbol', 'Map', 'Set',
  'parseInt', 'parseFloat', 'isNaN', 'isFinite',
  'escape', 'unescape', 'encodeURIComponent', 'decodeURIComponent', 'encodeURI', 'decodeURI',
  'Uint8Array', 'Int8Array', 'Uint8ClampedArray', 'Uint16Array', 'Int16Array', 'Uint32Array', 'Int32Array',
  'Float32Array', 'Float64Array', 'BigInt64Array', 'BigUint64Array', 'ArrayBuffer',
  'TextDecoder', 'TextEncoder', 'atob', 'btoa',
  'Error', 'TypeError', 'RangeError',
  'arguments', 'undefined', 'NaN', 'Infinity',
]);

export interface PurityResult {
  pure: boolean;
  /** Free identifiers found (sorted); empty when parsing failed. */
  globals: string[];
  reason: string;
}

/** Which constructor compiled the body; decides the wrapper (`yield`/`await` are only valid in the matching kind). */
export type FunctionFlavor = 'Function' | 'AsyncFunction' | 'GeneratorFunction' | 'AsyncGeneratorFunction';
const FLAVOR_PREFIX: Record<FunctionFlavor, string> = {
  Function: 'function',
  AsyncFunction: 'async function',
  GeneratorFunction: 'function*',
  AsyncGeneratorFunction: 'async function*',
};

const MAX_LIST = 12;
const list = (names: string[]): string => (names.length > MAX_LIST ? names.slice(0, MAX_LIST).join(', ') + ', ...' : names.join(', '));

/**
 * Decide whether a captured body is statically pure.
 * - kind 'function': `args` are Function(...) parameter strings; parsed as `(function(<args>){<body>\n})` (or the
 *   async / generator form matching `flavor`).
 * - kind 'script': eval / timer-string code; parsed as a sloppy script (runs in global scope via indirect eval).
 */
export function checkPurity(kind: 'function' | 'script', args: string[], body: string, flavor: FunctionFlavor = 'Function'): PurityResult {
  let ast: ReturnType<typeof parse>;
  const src = kind === 'function' ? `(${FLAVOR_PREFIX[flavor]}(${args.join(',')}){${body}\n})` : body;
  try {
    ast = parse(src, { sourceType: 'script', errorRecovery: true, allowReturnOutsideFunction: false });
  } catch (e) {
    return { pure: false, globals: [], reason: `impure: parse failed (${(e as Error).message.slice(0, 200)})` };
  }
  if (ast.errors && ast.errors.length > 0) {
    return { pure: false, globals: [], reason: `impure: parse errors (${String(ast.errors[0]?.message ?? '').slice(0, 200)})` };
  }
  if (kind === 'function') {
    // Guard against bodies that break out of the wrapper, e.g. `}); evil(); (function(){`.
    const prog = ast.program;
    const only = prog.body.length === 1 ? prog.body[0] : undefined;
    if (!only || only.type !== 'ExpressionStatement' || only.expression.type !== 'FunctionExpression') {
      return { pure: false, globals: [], reason: 'impure: body does not form a single function expression' };
    }
  }
  const globals = new Set<string>();
  try {
    traverse(ast, {
      Program(path: NodePath<t.Program>) {
        for (const name of Object.keys((path.scope as unknown as { globals: Record<string, unknown> }).globals)) globals.add(name);
      },
      // Belt and braces: implicit global assignment (`x = 1`) and undeclared update targets.
      AssignmentExpression(path: NodePath<t.AssignmentExpression>) {
        const left = path.node.left;
        if (left.type === 'Identifier' && !path.scope.hasBinding(left.name, true)) globals.add(left.name);
      },
      UpdateExpression(path: NodePath<t.UpdateExpression>) {
        const arg = path.node.argument;
        if (arg.type === 'Identifier' && !path.scope.hasBinding(arg.name, true)) globals.add(arg.name);
      },
    });
  } catch (e) {
    return { pure: false, globals: [], reason: `impure: scope analysis failed (${(e as Error).message.slice(0, 200)})` };
  }
  const sorted = [...globals].sort();
  const bad = sorted.filter((g) => !PURE_GLOBALS.has(g));
  if (bad.length > 0) return { pure: false, globals: sorted, reason: `impure: free identifiers ${list(bad)}` };
  return { pure: true, globals: sorted, reason: `pure: free identifiers {${list(sorted)}} are safe builtins` };
}
