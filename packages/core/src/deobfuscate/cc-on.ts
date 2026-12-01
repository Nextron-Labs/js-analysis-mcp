// Expose JScript conditional compilation (/*@cc_on ... @*/, //@cc_on, @if/@elif/@else/@end, @set).
// Parsers treat these regions as comments, so code inside them is invisible to static analysis (spike §3).
// We rewrite each conditional-compilation comment into plain JS so it gets parsed and analysed.
// The result is meant for analysis, not for faithful execution.
import { isSafeToParse, safeParseSync } from '../oxc-safe.ts';

export interface CcOnResult {
  code: string;
  changed: boolean;
  regions: number;
}

const IF_MARK = '\u0000IF';

function translate(inner: string): string {
  return inner
    .replace(/@cc_on\b\s*;?/g, '')
    .replace(/@set\s+@([A-Za-z_$][\w$]*)\s*=\s*([^\n;]*);?/g, 'var __cc_$1 = $2;')
    .replace(/@if\s*\(/g, `${IF_MARK}(`)
    .replace(/@elif\s*\(/g, `} else ${IF_MARK}(`)
    .replace(/@else\b/g, '} else {')
    .replace(/@end\b/g, '}')
    .replace(/@(_?[A-Za-z_$][\w$]*)/g, '__cc_$1');
}

/** Turn each marked `IF(cond)` into `if (cond) {` by finding the balanced closing parenthesis. */
function openBlocks(src: string): string {
  let out = '';
  let i = 0;
  for (let at = src.indexOf(IF_MARK); at !== -1; at = src.indexOf(IF_MARK, i)) {
    let j = at + IF_MARK.length;
    let depth = 0;
    for (; j < src.length; j++) {
      if (src[j] === '(') depth++;
      else if (src[j] === ')' && --depth === 0) break;
    }
    if (j >= src.length) {
      out += src.slice(i, at) + 'if ' + src.slice(at + IF_MARK.length);
      return out;
    }
    out += src.slice(i, at) + 'if ' + src.slice(at + IF_MARK.length, j + 1) + ' {';
    i = j + 1;
  }
  return out + src.slice(i);
}

/** Returns the code with every conditional-compilation comment turned into code. Static; never executes anything. */
export function exposeCcOn(code: string): CcOnResult {
  if (!/@cc_on|\/\*@|\/\/@/.test(code)) return { code, changed: false, regions: 0 };
  if (!isSafeToParse(code)) return { code, changed: false, regions: 0 };
  const { comments } = safeParseSync('cc.js', code, { sourceType: 'script' });
  const regions = comments.filter((c) => c.value.startsWith('@'));
  if (!regions.length) return { code, changed: false, regions: 0 };
  let out = '';
  let last = 0;
  for (const c of regions) {
    // Keep '@cc_on'/'@if' tokens intact; drop only a bare leading '@' (as in '/*@\n ... @*/') and the closing '@'.
    let inner = c.value.replace(/^@(?![A-Za-z_$])/, '');
    if (c.type === 'Block' && inner.endsWith('@')) inner = inner.slice(0, -1);
    const js = openBlocks(translate(inner));
    out += code.slice(last, c.start) + `/* jsa:cc_on */ ${js} /* jsa:end_cc_on */`;
    last = c.end;
  }
  out += code.slice(last);
  return { code: out, changed: out !== code, regions: regions.length };
}
