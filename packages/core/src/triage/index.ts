// Triage: static fingerprints of obfuscation families, evasion indicators and dialect.
// One oxc parse (raw transfer) + one iterative AST pass + a handful of linear regex scans.
import type { FamilyMatch, Indicator, ObfuscationFamilyId, TriageResult } from '../types.ts';
import { paddingIndicator } from '../ingest/text.ts';
import { collectFacts, type Facts } from './facts.ts';
import { parseProgram } from './parse.ts';

export { parseProgram, parseErrors, looksLikeJs } from './parse.ts';

export interface TriageHint {
  dialectHint?: 'jscript' | 'node' | 'browser';
  name?: string;
}

const UNSUPPORTED: ReadonlySet<ObfuscationFamilyId> = new Set(['js-confuser', 'state-machine', 'jsfuck', 'aaencode', 'jjencode']);

function shannon(code: string): number {
  if (code.length === 0) return 0;
  const counts = new Uint32Array(65536);
  for (let i = 0; i < code.length; i++) counts[code.charCodeAt(i)]!++;
  let h = 0;
  for (let i = 0; i < 65536; i++) {
    const n = counts[i]!;
    if (n) {
      const p = n / code.length;
      h -= p * Math.log2(p);
    }
  }
  return h;
}

function lineStats(code: string): { lines: number; maxLineLength: number } {
  let lines = 1;
  let max = 0;
  let last = 0;
  let idx = code.indexOf('\n');
  while (idx >= 0) {
    const len = idx - last - (idx > last && code.charCodeAt(idx - 1) === 13 ? 1 : 0);
    if (len > max) max = len;
    lines++;
    last = idx + 1;
    idx = code.indexOf('\n', last);
  }
  if (code.length - last > max) max = code.length - last;
  return { lines, maxLineLength: max };
}

function countMatches(re: RegExp, s: string, cap = 10_000): number {
  let n = 0;
  re.lastIndex = 0;
  while (re.exec(s) && ++n < cap) {
    /* count */
  }
  return n;
}

/** jjencode prologue `$=~[];$={___:++$,...` (custom global name allowed). Anchored on the literal `~[];`. */
function findJjencode(code: string): string | null {
  let from = 0;
  for (let n = 0; n < 50; n++) {
    const i = code.indexOf('~[];', from);
    if (i < 0) return null;
    from = i + 4;
    const m = /([\w$]{1,40})\s*=\s*$/.exec(code.slice(Math.max(0, i - 48), i));
    if (!m) continue;
    const name = m[1]!;
    const after = code.slice(from, from + 80).replace(/\s+/g, '');
    if (after.startsWith(`${name}={___:++${name}`)) return code.slice(i - m[0].length, Math.min(code.length, from + 30));
  }
  return null;
}

function shortCode(code: string, start: number, end: number, max = 60): string {
  const s = code.slice(start, Math.min(end, start + max)).replace(/\s+/g, ' ');
  return end - start > max ? s + '…' : s;
}

class Families {
  readonly map = new Map<ObfuscationFamilyId, FamilyMatch>();
  add(id: ObfuscationFamilyId, confidence: number, evidence: string): void {
    const m = this.map.get(id) ?? { id, confidence: 0, evidence: [], unsupported: UNSUPPORTED.has(id) };
    m.confidence = Math.min(1, Math.round((m.confidence + confidence) * 100) / 100);
    if (m.evidence.length < 12) m.evidence.push(evidence);
    this.map.set(id, m);
  }
  get(id: ObfuscationFamilyId): FamilyMatch | undefined {
    return this.map.get(id);
  }
}

/** Fingerprint obfuscation families, evasion indicators and dialect. Static only, fast (< 50 ms for 1 MB). */
export function triage(code: string, hint: TriageHint = {}): TriageResult {
  const { lines, maxLineLength } = lineStats(code);
  const entropy = Math.round(shannon(code) * 1000) / 1000;
  const indicators: Indicator[] = [];
  const fam = new Families();

  // ---------------------------------------------------------------- whole-text encodings (no AST needed)
  let nonWs = 0;
  let jsfuckChars = 0;
  for (let i = 0; i < code.length; i++) {
    const c = code.charCodeAt(i);
    if (c === 32 || c === 9 || c === 10 || c === 13) continue;
    nonWs++;
    if (c === 91 || c === 93 || c === 40 || c === 41 || c === 33 || c === 43) jsfuckChars++;
  }
  if (nonWs >= 100 && jsfuckChars / nonWs >= 0.97) fam.add('jsfuck', 0.95, `${Math.round((jsfuckChars / nonWs) * 1000) / 10}% of non-space chars are []()!+`);
  else if (nonWs >= 2000 && jsfuckChars / nonWs >= 0.8) fam.add('jsfuck', 0.6, `${Math.round((jsfuckChars / nonWs) * 1000) / 10}% of non-space chars are []()!+ (partial JSFuck)`);
  const aaHits = countMatches(/ﾟ[ωДΘｰ]ﾟ/g, code, 1000);
  if (aaHits >= 10 || code.includes('ﾟωﾟﾉ= /｀ｍ´）ﾉ')) fam.add('aaencode', 0.95, `${aaHits} aaencode emoticon tokens (ﾟωﾟ/ﾟДﾟ/ﾟΘﾟ/ﾟｰﾟ)`);
  const jj = findJjencode(code);
  if (jj) fam.add('jjencode', 0.95, `jjencode prologue ${JSON.stringify(jj)}`);
  const ccon = code.match(/\/\*@cc_on|@cc_on\b|\/\*@if\s*\(|@if\s*\(\s*@_|@set\s+@|@_jscript_version|@_jscript_build|@_win32\b|@_win64\b/g);
  if (ccon) fam.add('cc-on', 0.9, `conditional compilation tokens: ${[...new Set(ccon)].slice(0, 5).join(', ')}`);

  // ---------------------------------------------------------------- AST pass
  const parsed = parseProgram(code, hint.name);
  let facts: Facts | null = null;
  if (parsed.program) facts = collectFacts(parsed.program, code);
  if (parsed.errors.length) {
    indicators.push({ id: 'parse-error', detail: `${parsed.errors.length} parse error(s); first: ${parsed.errors[0]!.slice(0, 160)}`, severity: 'info' });
  }

  // obfuscator.io-style names are a cheap supporting signal (not required: Stage 1 uses mangled names)
  const hexNames = countMatches(/\b_0x[0-9a-f]{4,6}\b/g, code, 5000);

  if (facts) {
    const f = facts;
    // ---------- obfuscator-io
    const topDecoder = [...f.literalArgCalls.entries()].sort((a, b) => b[1] - a[1])[0];
    const literalCallTotal = [...f.literalArgCalls.values()].reduce((a, b) => a + b, 0);
    const memoised = [...f.selfReturnAssigns].filter((n) => f.functionNames.has(n));
    if (f.maxStringArray >= 20 && memoised.length) {
      fam.add('obfuscator-io', 0.4, `string-array function ${memoised[0]}() returns a ${f.maxStringArray}-element string array and reassigns itself`);
    } else if (f.maxStringArray >= 50) {
      fam.add('obfuscator-io', 0.2, `${f.maxStringArray}-element string array literal`);
    }
    if (f.rotatorLoops.length) fam.add('obfuscator-io', 0.35, `string-array rotator loop ${f.rotatorLoops[0]} (parseInt + push/shift)`);
    if (topDecoder && topDecoder[1] >= 20 && (fam.get('obfuscator-io') || hexNames >= 20)) {
      fam.add('obfuscator-io', 0.25, `${literalCallTotal} decoder calls with numeric literal args (top: ${topDecoder[0]}(0x…) ×${topDecoder[1]})`);
    }
    if (hexNames >= 20 && fam.get('obfuscator-io')) fam.add('obfuscator-io', 0.1, `${hexNames} _0x… identifiers`);
    if (f.selfDefendingRegex) fam.add('obfuscator-io', 0.1, 'self-defending regex (((.+)+)+)+$');

    // ---------- dictionary-packer: alias = fn[decoded] (→ Function), alias('', body)(...)
    for (const [alias, src] of f.computedAliases) {
      const empty = f.emptyFirstArgCalls.get(alias);
      if (!empty) continue;
      const isFn = f.functionNames.has(src.object);
      const dbl = f.doubleCalls.get(alias) ?? 0;
      if (!isFn && dbl === 0) continue;
      fam.add('dictionary-packer', 0.5, `${shortCode(code, src.start, src.end, 40)}: computed lookup on ${isFn ? 'function ' : ''}${src.object} (Function constructor via decoded "constructor" key)`);
      fam.add('dictionary-packer', 0.2, `${empty.count}× ${alias}('', …) Function-style calls, e.g. ${empty.sample}`);
      if (dbl) fam.add('dictionary-packer', 0.25, `${alias}('',x)(…) double call ×${dbl}`);
      break;
    }
    if (!fam.get('dictionary-packer') && f.constructorLiteralLookups > 0 && f.literalArgCalls.size > 0 && /\[\s*['"]constructor['"]\s*\]\s*\([^)]{0,200}\)\s*\(/.test(code)) {
      fam.add('dictionary-packer', 0.45, `['constructor'](…)(…) Function constructor invocation (${f.constructorLiteralLookups} lookups)`);
    }

    // ---------- function-wrapper
    const bigCtor = f.functionCtorCalls.filter((c) => c.literalArgs && c.bodyLength >= 200).sort((a, b) => b.bodyLength - a.bodyLength)[0];
    if (bigCtor) {
      const coverage = (bigCtor.end - bigCtor.start) / Math.max(1, code.trim().length);
      const args = bigCtor.params.map((p) => JSON.stringify(p.slice(0, 20))).join(',');
      fam.add('function-wrapper', 0.6, `${bigCtor.isNew ? 'new ' : ''}Function(${args}${args ? ',' : ''}<${bigCtor.bodyLength} chars>) with a literal body`);
      if (coverage >= 0.8) fam.add('function-wrapper', 0.35, `the Function(...) call spans ${Math.round(coverage * 100)}% of the code`);
    }

    // ---------- eval-packer
    if (f.evalPacker) fam.add('eval-packer', 0.9, `eval(function(p,a,c,k,e,…){…}) ×${f.evalPacker}`);
    if (f.evalLiteral && f.maxStringLength >= 500) fam.add('eval-packer', 0.4, `eval("<string literal>") ×${f.evalLiteral}`);

    // ---------- js-confuser
    const withLoops = f.loopSwitches.filter((l) => l.viaWith);
    let jc = 0;
    const jcEv: string[] = [];
    if (f.generators >= 3) {
      jc += 0.25;
      jcEv.push(`${f.generators} generator functions (function*)`);
    }
    if (withLoops.length) {
      jc += 0.3;
      jcEv.push(`${withLoops.length} while(…) with(…) switch(…) flattened loops`);
    } else if (f.withStatements >= 3) {
      jc += 0.15;
      jcEv.push(`${f.withStatements} with statements`);
    }
    if (f.integrityRegex) {
      jc += 0.3;
      jcEv.push('integrity check regex / |\\n|;|,|\\{|\\}|\\(|\\)|\\.|\\[|\\]/g (strips toString() of formatting)');
    }
    if (topDecoder && topDecoder[1] >= 100 && !fam.get('obfuscator-io')) {
      jc += 0.2;
      jcEv.push(`one decoder ${topDecoder[0]}(<number>) called ${topDecoder[1]}×`);
    }
    if (jc >= 0.5) for (let i = 0; i < jcEv.length; i++) fam.add('js-confuser', i === 0 ? jc : 0, jcEv[i]!);

    // ---------- state-machine (huge while(f(state)!==K) switch(f(state)))
    if (!fam.get('js-confuser')) {
      const machines = f.loopSwitches.filter((l) => !l.viaWith && (l.cases >= 50 || (l.end - l.start >= 50_000 && l.cases >= 10)));
      if (machines.length) {
        // span of outermost machines only (nested loops would be double counted)
        let span = 0;
        let coveredTo = -1;
        for (const l of [...machines].sort((a, b) => a.start - b.start)) {
          if (l.start >= coveredTo) {
            span += l.end - l.start;
            coveredTo = l.end;
          }
        }
        const cases = machines.reduce((a, l) => a + l.cases, 0);
        const sentinel = machines.filter((l) => l.numericSentinel).length;
        const big = machines.sort((a, b) => b.end - b.start - (a.end - a.start))[0]!;
        fam.add('state-machine', 0.5, `${machines.length} loop-driven switch machine(s), ${cases} cases total; largest ${big.cases} cases over ${big.end - big.start} chars: ${shortCode(code, big.start, big.end, 50)}`);
        if (span >= code.length * 0.3) fam.add('state-machine', 0.25, `machines span ${Math.round((span / code.length) * 100)}% of the code`);
        if (sentinel) fam.add('state-machine', 0.15, `${sentinel} loop(s) compare a state function against a numeric sentinel`);
      }
    }

    // ---------- charcode-arith
    if (f.fromCharCodeComputed >= 5 || f.maxFromCharCodeArgs >= 20) {
      fam.add('charcode-arith', f.fromCharCodeComputed >= 20 ? 0.7 : 0.5, `String.fromCharCode: ${f.fromCharCodeCalls} calls, ${f.fromCharCodeComputed} with computed args, max ${f.maxFromCharCodeArgs} args`);
    }

    // ---------- indicators from facts
    if (f.highEntropyStrings) indicators.push({ id: 'high-entropy-strings', detail: `${f.highEntropyStrings} string literal(s) ≥64 chars with entropy ≥4.8 bits/char (longest literal ${f.maxStringLength})`, severity: 'medium' });
    if (f.hexEscapedStrings >= 10 && f.hexEscapedStrings >= f.stringLiterals * 0.2) indicators.push({ id: 'hex-escaped-strings', detail: `${f.hexEscapedStrings}/${f.stringLiterals} string literals use \\x/\\u escapes`, severity: 'low' });
    if (f.debuggerStatements || f.antiDebugStrings) indicators.push({ id: 'anti-debug', detail: `${f.debuggerStatements} debugger statement(s), ${f.antiDebugStrings} 'debugger' string fragment(s)`, severity: 'medium' });
    if (f.selfDefendingRegex) indicators.push({ id: 'self-defending', detail: 'catastrophic-backtracking self-defending regex (obfuscator.io selfDefending)', severity: 'medium' });
    if (f.integrityRegex) indicators.push({ id: 'integrity-check', detail: 'function source integrity check (toString() with formatting stripped by regex)', severity: 'medium' });
    if (f.requireDynamic) indicators.push({ id: 'dynamic-require', detail: `${f.requireDynamic} require() call(s) with a non-literal argument`, severity: 'medium' });
    if (f.dynamicFunctionCtor || f.evalDynamic || f.functionCtorCalls.length || f.constructorLiteralLookups) {
      indicators.push({
        id: 'dynamic-code',
        detail: `Function(…) literal ×${f.functionCtorCalls.length}, Function(…) computed ×${f.dynamicFunctionCtor}, eval computed ×${f.evalDynamic}, .constructor(…)/['constructor'] ×${f.constructorLiteralLookups}`,
        severity: f.dynamicFunctionCtor || f.evalDynamic ? 'high' : 'medium',
      });
    }
    if (f.teaConstant) indicators.push({ id: 'crypto-constant', detail: `TEA/XTEA delta 0x9e3779b9 ×${f.teaConstant} (custom string decryption)`, severity: 'low' });
  } else {
    // parse failed hard: regex fallbacks for the most common families
    if (/while\s*\(\s*!!\[\]\s*\)\s*\{\s*try\s*\{/.test(code)) fam.add('obfuscator-io', 0.4, 'rotator while(!![]){try{ (regex, parse failed)');
    if (/eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,/.test(code)) fam.add('eval-packer', 0.8, 'eval(function(p,a,c,k,e,… (regex, parse failed)');
  }

  // ---------------------------------------------------------------- text indicators
  const pad = paddingIndicator(code);
  if (pad) indicators.push(pad);
  if (maxLineLength >= 10_000) indicators.push({ id: 'very-long-line', detail: `longest line ${maxLineLength} chars`, severity: 'low' });
  const envRe = /\bprocess\.(platform|arch)\b|\bos\.(platform|hostname|userInfo|type|release|cpus|totalmem)\s*\(|\bprocess\.env\.(CI|USER|USERNAME|COMPUTERNAME|USERDOMAIN|HOME)\b|getTimezoneOffset\s*\(|Intl\.DateTimeFormat\(\)\.resolvedOptions|navigator\.(language|userAgent|webdriver)|Win32_ComputerSystem|Win32_BIOS|\b(VBOX|VirtualBox|VMware|vmtoolsd|SbieDll|sandboxie)\b/gi;
  const env = code.length <= 8 * 1024 * 1024 ? code.match(envRe) : null;
  if (env && env.length) {
    const uniq = [...new Set(env.map((e) => e.replace(/\s+/g, '')))].slice(0, 8);
    indicators.push({ id: 'env-gating', detail: `environment probes: ${uniq.join(', ')}`, severity: 'low' });
  }

  // ---------------------------------------------------------------- minified / none
  let families = [...fam.map.values()].filter((m) => m.confidence >= 0.4);
  if (families.length === 0) {
    const ws = code.length ? (code.length - nonWs) / code.length : 0;
    if (code.length >= 2000 && (maxLineLength >= 1000 || lines <= 3) && ws < 0.08) {
      families.push({ id: 'minified', confidence: 0.6, evidence: [`${lines} line(s), longest ${maxLineLength} chars, ${Math.round(ws * 1000) / 10}% whitespace`], unsupported: false });
    } else {
      families.push({ id: 'none', confidence: 0.7, evidence: ['no obfuscation fingerprint matched'], unsupported: false });
    }
  }
  families = families.sort((a, b) => b.confidence - a.confidence);

  return {
    families,
    indicators,
    stats: {
      size: code.length,
      lines,
      maxLineLength,
      entropy,
      ...(facts ? { stringLiteralRatio: Math.round((facts.stringChars / Math.max(1, code.length)) * 1000) / 1000 } : {}),
    },
    dialect: detectDialect(code, hint),
  };
}

function detectDialect(code: string, hint: TriageHint): TriageResult['dialect'] {
  if (hint.dialectHint) return hint.dialectHint;
  const n = (hint.name ?? '').toLowerCase();
  if (/\.(jse|wsf|hta|wsh)$/.test(n)) return 'jscript';
  const sample = code.length > 4 * 1024 * 1024 ? code.slice(0, 2 * 1024 * 1024) + code.slice(-2 * 1024 * 1024) : code;
  const js = countMatches(/\b(ActiveXObject|WScript\.|GetObject\s*\(|Enumerator\s*\(|WSH\.)|@cc_on/g, sample, 100);
  const node = countMatches(/\brequire\s*\(|\bmodule\.exports\b|\bexports\.[\w$]+\s*=|\bprocess\.(env|argv|platform|exit|cwd|nextTick|on)\b|\bBuffer\.(from|alloc|concat)\b|\b__dirname\b|\b__filename\b|\bglobalThis\.process\b/g, sample, 100);
  const browser = countMatches(/\b(document\.|window\.|navigator\.|XMLHttpRequest\b|localStorage\b|location\.(href|hostname)\b)/g, sample, 100);
  if (js > 0 && js >= node) return 'jscript';
  if (node > 0 && node >= browser) return 'node';
  if (browser > 0) return 'browser';
  if (js > 0) return 'jscript';
  // weaker Node signal: bare `module`/`require` identifiers (obfuscated code keeps them out of call shape)
  if (/\b(require|module)\b/.test(sample) && !/\bdocument\b/.test(sample)) return 'node';
  return 'unknown';
}
