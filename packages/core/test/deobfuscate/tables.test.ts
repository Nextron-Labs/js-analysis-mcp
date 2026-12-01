// js-confuser 'high' preset string transforms: duplicate-literal tables, get-global helpers (also through the packed
// Function's parameter) and single-call decoders. Programs are our own; each is executed before and after.
import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import { inlineDecoderCalls } from '../../src/deobfuscate/decoders.ts';
import { inlineScopeDecoderCalls } from '../../src/deobfuscate/scope-decoders.ts';
import { createSandboxEval } from '../../src/sandbox/index.ts';

const sandbox = createSandboxEval({ timeoutMs: 20000 });
after(() => sandbox.dispose());
const run = async (code: string, prefix = '') => sandbox(`${prefix}${code}\n;globalThis.__out`);

test('program-level literal tables are inlined; decoders then see literal arguments', async () => {
  const code = `const T = ["b", 0, 1, undefined, "slice", 13];
var S = "xhttp://tab.example.invalid/k";
function dec(a, b) { return S[T[4]](a, a + b); }
globalThis.__out = [dec(T[2], 29), typeof T[3], T.length].join("|");`;
  const expected = await run(code);
  const t = await inlineScopeDecoderCalls(code, sandbox);
  assert.ok(t.changed, JSON.stringify(t.decoders));
  assert.match(t.code, /dec\(1, 29\)/);
  const d = await inlineDecoderCalls(t.code, sandbox);
  assert.match(d.code, /"http:\/\/tab\.example\.invalid\/k"/);
  assert.equal(await run(d.code), expected);
});

test('scope-object literal tables are inlined, computed reads keep them usable', async () => {
  const code = `function F(R = { G: {} }, n) {
  R.G.tab = [0, "a", 8, "push"];
  var out = [];
  out[R.G.tab[3]](R.G.tab[1] + R.G.tab[n % 2]);
  return out.join(",") + R.G.tab.length;
}
globalThis.__out = F(undefined, 3);`;
  const expected = await run(code);
  const t = await inlineScopeDecoderCalls(code, sandbox);
  assert.match(t.code, /out\["push"\]\("a" \+ R\.G\.tab\[n % 2\]\)/);
  assert.equal(await run(t.code), expected);
});

test('a table that escapes (could be mutated) is left alone', async () => {
  const code = `var T = [1, 2, 3];
function bump(a) { a[0] = 100; }
bump(T);
globalThis.__out = T[0] + T[1];`;
  const expected = await run(code);
  const t = await inlineScopeDecoderCalls(code, sandbox);
  assert.equal(t.changed, false);
  assert.equal(await run(t.code), expected);
});

test('program-level get-global helper (with the pack parameter alternative) is replaced by safe builtins', async () => {
  // Body of a packed Function("P", body): P is the getter object passed by the wrapper.
  const body = `function getGlobal() {
  var a = [function () { return globalThis; }, function () { return P.g; }, function () { return new Function("return this")(); }];
  for (var i = 0; i < a.length; i++) { try { var g = a[i](); if (g && g.String) return g; } catch (e) {} }
}
var Str = getGlobal().String;
var TAB = "xhttp://packed.example.invalid/";
function dec(a, b) { return Str(TAB.slice(a, a + b)); }
globalThis.__out = dec(1, 30);`;
  const prefix = 'var P = { get g() { return globalThis; } };\n';
  const expected = await run(body, prefix);
  const d = await inlineDecoderCalls(body, sandbox, { params: ['P'] });
  assert.match(d.decoders[0]!.reason, /get-global helper\(s\) getGlobal replaced by safe builtins/);
  assert.match(d.code, /"http:\/\/packed\.example\.invalid\/"/);
  assert.equal(await run(d.code, prefix), expected);
  // Without knowing P is the packed Function's parameter, the helper stays impure and nothing runs.
  const d2 = await inlineDecoderCalls(body, sandbox);
  assert.equal(d2.changed, false);
});
