// oxc-parser wrapper: sourceType selection, offset-preserving error repair, coverage estimate.
import { safeParseSync as parseSync } from '../oxc-safe.ts';
import type { AstNode } from './fold.ts';
import { LineIndex } from './lines.ts';

export type SourceType = 'script' | 'module' | 'commonjs';

export interface ParseError {
  message: string;
  offset?: number;
}

export interface ParseOutcome {
  program: AstNode;
  comments: { type: string; value: string; start: number; end: number }[];
  /** Errors of the first (unrepaired) parse of the chosen source type. */
  errors: ParseError[];
  /** Errors still present in the returned AST. */
  remainingErrors: ParseError[];
  sourceType: SourceType;
  /** 1-based lines (fully or partly) blanked with spaces to recover the rest of the file. */
  blankedLines: number[];
  /** Fraction of non-whitespace source characters covered by top-level statements (0..1). */
  coverage: number;
}

const MODULE_HINT = /import|export|outside a module|top level|top-level|'await'|`await`|return/i;
const MAX_REPAIRS = 16;
const REPAIR_BUDGET_MS = 1500; // total time for repair re-parses (each is a full parse)
const MAX_BLANK_LINE = 20000; // do not blank huge (minified) lines: the raw-text scan covers those

interface Attempt {
  program: AstNode;
  comments: ParseOutcome['comments'];
  errors: ParseError[];
  sourceType: SourceType;
}

function attempt(name: string, code: string, sourceType: SourceType): Attempt {
  const r = parseSync(name, code, { sourceType, preserveParens: false });
  const errors: ParseError[] = r.errors
    .filter((e) => e.severity !== 'Warning' && e.severity !== 'Advice')
    .map((e) => ({ message: e.message, offset: e.labels?.[0]?.start }));
  return { program: r.program as unknown as AstNode, comments: r.comments as ParseOutcome['comments'], errors, sourceType };
}

function nonWs(code: string, start: number, end: number): number {
  let n = 0;
  for (let i = start; i < end; i++) {
    const c = code.charCodeAt(i);
    if (c > 32 && c !== 0xa0 && c !== 0xfeff) n++;
  }
  return n;
}

/** Non-whitespace chars inside top-level statements (+ comments) / non-whitespace chars in the file. */
export function coverageOf(code: string, program: AstNode, comments: ParseOutcome['comments'], totalNonWs: number): number {
  if (totalNonWs === 0) return 1;
  const spans: [number, number][] = [];
  for (const s of program.body as AstNode[]) spans.push([s.start, s.end]);
  for (const c of comments) spans.push([c.start, c.end]);
  if (program.hashbang) spans.push([program.hashbang.start, program.hashbang.end]);
  spans.sort((a, b) => a[0] - b[0]);
  let covered = 0;
  let cur = -1;
  for (const [s, e] of spans) {
    const from = Math.max(s, cur);
    if (e > from) covered += nonWs(code, from, e);
    cur = Math.max(cur, e);
  }
  return Math.min(1, covered / totalNonWs);
}

function score(a: Attempt): number {
  return a.errors.length;
}

// oxc-parser (0.161, native) crashes the whole process (SIGSEGV, uncatchable) on very deep nesting:
// measured ~14k nested parens, ~10k nested brackets, ~50k-term `+` chains. Refuse to parse well below that.
export const MAX_SAFE_NESTING = 3000;
export const MAX_SAFE_OPERATOR_RUN = 20000;

/**
 * Linear lexer-lite: max bracket nesting and the longest run of operator characters at one nesting level between
 * `;`/`,` separators (upper bound for binary/unary chain depth). Strings, templates, comments and escapes are skipped.
 */
export function nestingProfile(code: string): { maxDepth: number; maxOperatorRun: number } {
  let depth = 0;
  let maxDepth = 0;
  let maxRun = 0;
  const runs: number[] = [0];
  const n = code.length;
  for (let i = 0; i < n; i++) {
    const c = code.charCodeAt(i);
    switch (c) {
      case 34: // "
      case 39: // '
      case 96: {
        // `
        for (i++; i < n; i++) {
          const d = code.charCodeAt(i);
          if (d === 92) i++;
          else if (d === c || (c !== 96 && d === 10)) break;
        }
        break;
      }
      case 47: {
        // / : comments (division and regex literals are treated as operator chars)
        const d = code.charCodeAt(i + 1);
        if (d === 47) {
          while (i < n && code.charCodeAt(i) !== 10) i++;
        } else if (d === 42) {
          const e = code.indexOf('*/', i + 2);
          i = e < 0 ? n : e + 1;
        } else if (++runs[depth]! > maxRun) maxRun = runs[depth]!;
        break;
      }
      case 92: // backslash outside strings: skip the escaped char
        i++;
        break;
      case 40: // (
      case 91: // [
      case 123: // {
        depth++;
        if (depth > maxDepth) maxDepth = depth;
        runs[depth] = 0;
        break;
      case 41:
      case 93:
      case 125:
        if (depth > 0) depth--;
        break;
      case 59: // ;
      case 44: // ,
        runs[depth] = 0;
        break;
      case 43: // + - * % & | ^ ! ~ ? < > =
      case 45:
      case 42:
      case 37:
      case 38:
      case 124:
      case 94:
      case 33:
      case 126:
      case 63:
      case 60:
      case 62:
        if (++runs[depth]! > maxRun) maxRun = runs[depth]!;
        break;
    }
  }
  return { maxDepth, maxOperatorRun: maxRun };
}

/**
 * Parse with oxc. 'script' first (JScript-friendly); 'commonjs' / 'module' when the errors suggest it.
 * If errors remain, blank the offending lines (same length, so offsets stay valid) and re-parse.
 */
export function parseCode(code: string, name = 'layer.js'): ParseOutcome {
  const prof = nestingProfile(code);
  if (prof.maxDepth > MAX_SAFE_NESTING || prof.maxOperatorRun > MAX_SAFE_OPERATOR_RUN) {
    const message = `input nests too deeply for safe parsing (bracket depth ${prof.maxDepth}, operator run ${prof.maxOperatorRun}); AST analysis skipped`;
    return {
      program: { type: 'Program', start: 0, end: code.length, body: [], sourceType: 'script' },
      comments: [],
      errors: [{ message }],
      remainingErrors: [{ message }],
      sourceType: 'script',
      blankedLines: [],
      coverage: 0,
    };
  }
  let best = attempt(name, code, 'script');
  if (best.errors.length && best.errors.some((e) => MODULE_HINT.test(e.message))) {
    for (const st of ['commonjs', 'module'] as const) {
      const a = attempt(name, code, st);
      if (score(a) < score(best)) best = a;
      if (!a.errors.length) break;
    }
  }
  const firstErrors = best.errors;
  const total = nonWs(code, 0, code.length);
  let blanked: number[] = [];
  let cur = best;
  if (cur.errors.length) {
    const t0 = performance.now();
    const lines = new LineIndex(code);
    const firstOffset = (a: Attempt): number => a.errors.find((e) => e.offset !== undefined)?.offset ?? -1;
    let text = code;
    let covCur = coverageOf(code, cur.program, cur.comments, total);
    const steps: number[] = [];
    // best state seen so far (by coverage, then fewer errors)
    let bestState = { attempt: cur, cov: covCur, blanked: [] as number[] };
    for (let i = 0; i < MAX_REPAIRS && cur.errors.length && performance.now() - t0 < REPAIR_BUDGET_MS; i++) {
      const off = firstOffset(cur);
      if (off < 0) break;
      const line = lines.lineOf(off);
      const [ls0, le0] = lines.lineRange(line, text);
      // candidate repairs, smallest first: the `;`-delimited statement around the error on its line, the whole line,
      // the previous line (parsers often notice an unclosed `(`/`{` one line late), both lines
      const options: { lines: number[]; ranges: [number, number][] }[] = [];
      const semi = text.indexOf(';', off);
      if (semi >= 0 && semi < le0) {
        let from = off;
        while (from > ls0 && !';{}'.includes(text[from - 1]!)) from--;
        options.push({ lines: [line], ranges: [[from, semi + 1]] });
      }
      for (const set of [[line], [line - 1], [line - 1, line]]) {
        if (set.every((l) => l >= 1 && !steps.includes(l))) options.push({ lines: set, ranges: set.map((l) => lines.lineRange(l, text)) });
      }
      let accepted = false;
      for (const opt of options) {
        let candidate = text;
        let tooLong = false;
        for (const [s, e] of opt.ranges) {
          if (e - s > MAX_BLANK_LINE) tooLong = true;
          candidate = candidate.slice(0, s) + candidate.slice(s, e).replace(/[^\r\n\u2028\u2029]/g, ' ') + candidate.slice(e);
        }
        if (tooLong) continue;
        const ls = opt.lines;
        const next = attempt(name, candidate, cur.sourceType);
        const cov = coverageOf(code, next.program, next.comments, total);
        // progress: fewer errors, more coverage, or (with several errors, where oxc keeps no AST) the first error moved on
        const progress = next.errors.length < cur.errors.length || cov > covCur + 1e-9 || (next.errors.length <= cur.errors.length && firstOffset(next) > off);
        if (!progress) continue;
        text = candidate;
        steps.push(...ls);
        cur = next;
        covCur = cov;
        if (cov > bestState.cov + 1e-9 || (cov >= bestState.cov - 1e-9 && next.errors.length < bestState.attempt.errors.length)) {
          bestState = { attempt: next, cov, blanked: [...steps] };
        }
        accepted = true;
        break;
      }
      if (!accepted) break;
    }
    cur = bestState.attempt;
    blanked = bestState.blanked;
  }
  return {
    program: cur.program,
    comments: cur.comments,
    errors: firstErrors,
    remainingErrors: cur.errors,
    sourceType: cur.sourceType,
    blankedLines: blanked,
    coverage: coverageOf(code, cur.program, cur.comments, total),
  };
}
