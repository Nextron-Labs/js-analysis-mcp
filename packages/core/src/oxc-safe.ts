// The only place allowed to call oxc-parser's parseSync directly.
// oxc-parser 0.161 (native) kills the whole process with SIGSEGV on very deep nesting (~14k nested parens,
// ~10k nested brackets, ~50k-term `+` chains): uncatchable, so hostile input must never reach it unchecked.
import { parseSync as oxcParseSync } from 'oxc-parser';
import { MAX_SAFE_NESTING, MAX_SAFE_OPERATOR_RUN, nestingProfile } from './analysis/parse.ts';

export class UnsafeNestingError extends Error {
  readonly maxDepth: number;
  readonly maxOperatorRun: number;
  constructor(maxDepth: number, maxOperatorRun: number) {
    super(`input nests too deeply for safe parsing (bracket depth ${maxDepth}, operator run ${maxOperatorRun})`);
    this.maxDepth = maxDepth;
    this.maxOperatorRun = maxOperatorRun;
  }
}

/** True when oxc can parse `code` without risking a native crash. Linear time. */
export function isSafeToParse(code: string): boolean {
  const p = nestingProfile(code);
  return p.maxDepth <= MAX_SAFE_NESTING && p.maxOperatorRun <= MAX_SAFE_OPERATOR_RUN;
}

/** oxc `parseSync` behind the nesting guard. Throws UnsafeNestingError (catchable) instead of crashing. */
export const safeParseSync: typeof oxcParseSync = (filename, sourceText, options) => {
  const p = nestingProfile(sourceText);
  if (p.maxDepth > MAX_SAFE_NESTING || p.maxOperatorRun > MAX_SAFE_OPERATOR_RUN) throw new UnsafeNestingError(p.maxDepth, p.maxOperatorRun);
  return oxcParseSync(filename, sourceText, options);
};
