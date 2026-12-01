// Check 3: oxc-parser offsets (UTF-8 bytes vs UTF-16 code units), JScript quirks, error tolerance, speed.
import { parseSync } from 'oxc-parser';
import fs from 'node:fs';

const find = (node, pred, out = []) => {
  if (node && typeof node === 'object') {
    if (pred(node)) out.push(node);
    for (const k in node) if (k !== 'parent') find(node[k], pred, out);
  }
  return out;
};

// 3a. Offsets with non-ASCII text before the target node.
const src = 'var a = "Grüße 🦀 ünïcödé"; var target = "MARK";';
const { program } = parseSync('a.js', src, { sourceType: 'script', range: true });
const lit = find(program, (n) => n.type === 'Literal' && n.value === 'MARK')[0];
const utf16 = src.indexOf('"MARK"');
const utf8 = Buffer.byteLength(src.slice(0, utf16));
console.log(`3a offsets: node.start=${lit.start}, UTF-16 index=${utf16}, UTF-8 byte index=${utf8} -> ${lit.start === utf16 ? 'UTF-16 (JS string slice works)' : lit.start === utf8 ? 'UTF-8 bytes' : 'unknown'}; slice="${src.slice(lit.start, lit.end)}"; range=${JSON.stringify(lit.range)}; loc=${'loc' in lit}`);

// 3b. JScript-isms.
const cases = {
  cc_on: '/*@cc_on @if (@_jscript_version >= 5) var s = new ActiveXObject("WScript.Shell"); @end @*/ var x = 1;',
  enumerator: 'var e = new Enumerator(GetObject("winmgmts:").InstancesOf("Win32_Process")); for (; !e.atEnd(); e.moveNext()) {}',
  with_stmt: 'with (WScript) { Echo("hi"); }',
  octal_literal: 'var o = 0777; var s = "\\101";',
  html_comment: '<!-- legacy\nvar y = 2;\n-->',
  syntax_error: 'var a = ; var b = new ActiveXObject("ADODB.Stream");',
  return_at_top: 'if (x) return; var c = 3;',
};
for (const [name, code] of Object.entries(cases)) {
  const r = parseSync('a.js', code, { sourceType: 'script' });
  const ax = find(r.program, (n) => n.type === 'NewExpression' && n.callee?.name === 'ActiveXObject').length;
  console.log(`3b ${name.padEnd(14)} errors=${r.errors.length}${r.errors.length ? ` (${r.errors[0].message})` : ''}, body stmts=${r.program.body.length}, ActiveXObject nodes=${ax}, comments=${r.comments.length}`);
}

// 3c. Speed on a large input (heavy sample repeated to ~5 MB).
const big = fs.readFileSync('samples/wsh-dropper.heavy.js', 'utf8').repeat(450);
let t0 = performance.now();
const rb = parseSync('big.js', big, { sourceType: 'script' });
const parseMs = performance.now() - t0;
t0 = performance.now();
const n = find(rb.program, () => true).length;
console.log(`3c ${(big.length / 1e6).toFixed(1)} MB: parse ${parseMs.toFixed(0)} ms, naive full walk ${(performance.now() - t0).toFixed(0)} ms, ${n} objects, errors=${rb.errors.length}`);
