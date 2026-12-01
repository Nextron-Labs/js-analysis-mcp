// Thin oxc-parser wrapper shared by ingest (JS acceptance checks) and triage (single fingerprinting parse).
// Parsing is static: sample text is only ever handed to the parser, never evaluated.
import { rawTransferSupported, type parseSync } from 'oxc-parser';
import { safeParseSync } from '../oxc-safe.ts';

/** Loose AST node shape (ESTree-compatible oxc output). */
export interface AstNode {
  type: string;
  start: number;
  end: number;
  [key: string]: unknown;
}

export interface ParseOutcome {
  program: AstNode | null;
  errors: string[];
  ms: number;
}

let rawOk: boolean | undefined;
function useRawTransfer(): boolean {
  if (rawOk === undefined) {
    try {
      rawOk = rawTransferSupported();
    } catch {
      rawOk = false;
    }
  }
  return rawOk;
}

// 'commonjs' accepts top-level `return` (Function bodies, CJS modules) and still accepts sloppy-mode
// JScript constructs (`with`, legacy octal, HTML comments). Parens are not preserved so callee
// shapes like `(function(p,a,c,k,e,d){...})` match directly.
const BASE_OPTS = { sourceType: 'commonjs', preserveParens: false } as const;

/**
 * Full parse for AST inspection. Uses oxc raw transfer when available (eager deserialisation is
 * ~3x faster than the default JSON path on MB-sized single-line samples).
 */
export function parseProgram(code: string, name = 'sample.js'): ParseOutcome {
  const t0 = performance.now();
  try {
    const opts: Record<string, unknown> = { ...BASE_OPTS };
    if (useRawTransfer()) opts['experimentalRawTransfer'] = true;
    const r = safeParseSync(safeName(name), code, opts as Parameters<typeof parseSync>[2]);
    const program = r.program as unknown as AstNode;
    const errors = r.errors.map((e) => e.message);
    return { program, errors, ms: performance.now() - t0 };
  } catch (e) {
    return { program: null, errors: [`parser failure: ${(e as Error).message}`], ms: performance.now() - t0 };
  }
}

/** Parse errors only (the default binding's lazy getters mean the AST is never materialised). */
export function parseErrors(code: string, name = 'sample.js'): string[] {
  try {
    const r = safeParseSync(safeName(name), code, BASE_OPTS);
    return r.errors.map((e) => e.message);
  } catch (e) {
    return [`parser failure: ${(e as Error).message}`];
  }
}

/** The file name only steers oxc's language detection; force a .js name so .ts/.tsx/.jsx never apply. */
function safeName(name: string): string {
  return /\.(c|m)?js$/i.test(name) ? name.replace(/[^\w.-]/g, '_') : 'sample.js';
}

/**
 * Heuristic "this text is JavaScript": parses with zero (or very few, relative to size) errors and has
 * real statement structure. A long base64 blob parses as a lone identifier/expression, so structure is
 * required: at least two of `( ; {` and a minimum density of them.
 */
export function looksLikeJs(code: string, opts: { allowErrors?: boolean } = {}): boolean {
  const trimmed = code.trim();
  if (trimmed.length === 0) return false;
  let punct = 0;
  for (let i = 0; i < code.length; i++) {
    const c = code.charCodeAt(i);
    if (c === 40 /* ( */ || c === 59 /* ; */ || c === 123 /* { */) punct++;
  }
  if (punct < 2 || punct < code.length / 1000) return false;
  const errors = parseErrors(code);
  if (errors.length === 0) return true;
  if (!opts.allowErrors) return false;
  // "few errors relative to size": at most 1 error per 64 KiB, max 5
  return errors.length <= Math.min(5, Math.max(1, Math.floor(code.length / 65536)));
}
