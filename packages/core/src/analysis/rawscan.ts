// Raw-text fallback: string literals by regex (linear patterns) + anchored IOC regexes over the whole text.
// Used when the AST is missing or partial, so IOCs are never lost to a parse error.

export interface RawString {
  value: string;
  start: number;
  end: number;
  quote: '"' | "'" | '`';
}

// Linear (no nested quantifiers): a quote, then non-quote/non-backslash/non-newline chars or escape pairs.
const STRING_RE = /"(?:[^"\\\n\r]|\\[\s\S])*"|'(?:[^'\\\n\r]|\\[\s\S])*'|`(?:[^`\\]|\\[\s\S])*`/g;
const MAX_STRINGS = 200_000;

/** Decode JS string escapes without evaluating anything. */
export function unescapeJs(s: string): string {
  if (!s.includes('\\')) return s;
  return s.replace(/\\(?:x([0-9a-fA-F]{2})|u\{([0-9a-fA-F]{1,6})\}|u([0-9a-fA-F]{4})|([0-7]{1,3})|(\r\n|[\s\S]))/g, (_m, x, ub, u, oct, ch) => {
    if (x) return String.fromCharCode(parseInt(x, 16));
    if (ub) {
      const cp = parseInt(ub, 16);
      return cp <= 0x10ffff ? String.fromCodePoint(cp) : '';
    }
    if (u) return String.fromCharCode(parseInt(u, 16));
    if (oct) return oct === '0' ? '\0' : String.fromCharCode(parseInt(oct, 8) & 0xff);
    switch (ch) {
      case 'n':
        return '\n';
      case 'r':
        return '\r';
      case 't':
        return '\t';
      case 'b':
        return '\b';
      case 'f':
        return '\f';
      case 'v':
        return '\v';
      case '\n':
      case '\r':
      case '\r\n':
      case ' ':
      case ' ':
        return '';
      default:
        return ch;
    }
  });
}

/** String-literal-shaped substrings of `code` (may include false matches inside comments/regexes; fine for IOC scanning). */
export function extractStrings(code: string): RawString[] {
  const out: RawString[] = [];
  for (const m of code.matchAll(STRING_RE)) {
    if (out.length >= MAX_STRINGS) break;
    const q = m[0][0] as RawString['quote'];
    const inner = m[0].slice(1, -1);
    if (!inner) continue;
    out.push({ value: unescapeJs(inner), start: m.index, end: m.index + m[0].length, quote: q });
  }
  return out;
}
