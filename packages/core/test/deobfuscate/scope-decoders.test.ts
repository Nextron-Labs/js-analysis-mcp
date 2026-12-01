// Scope-object decoders. Programs are our own (pure) test code in js-confuser's post-unflattening shape, so they can be
// executed before and after inlining to check behaviour is unchanged.
import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import JsConfuser from 'js-confuser';
import { inlineDecoderCalls } from '../../src/deobfuscate/decoders.ts';
import { inlineScopeDecoderCalls } from '../../src/deobfuscate/scope-decoders.ts';
import { unflattenStateMachines } from '../../src/deobfuscate/unflatten/index.ts';
import { createSandboxEval } from '../../src/sandbox/index.ts';

const sandbox = createSandboxEval({ timeoutMs: 20000 });
after(() => sandbox.dispose());
const run = async (code: string) => sandbox(`${code}\n;globalThis.__out`);

// Entry function F defines the decoder on the shared scope object "G"; entry function H uses it through another root.
const PROGRAM = `
var TABLE = "xhttp://c2.example.invalid/gatey/u/fz";
function slice(a, b) { return TABLE.slice(a, a + b); }
function F(R = { G: {} }, rt, args) {
  R.G.getGlobal = function () { return globalThis; };
  R.G.Str = (1, R.G.getGlobal)().String;
  R.G.dec = function (a, b) { return slice(a, b); };
  R.G.upper = function (a, b) { return (1, R.G.Str)(slice(a, b)).toUpperCase(); };
  R.G.host = function (n) { return require("os").hostname() + n; };
  return H({ G: R.G, L: {} }, rt);
}
function H(Q = { G: {} }, rt) {
  function local(a, b) { return (1, Q.G.dec)(a, b) + "!"; }
  Q.L.wrap = function (a, b) { return local(a, b); };
  var out = [(1, Q.G.dec)(1, 26), (1, Q.G.dec)(27, 4), (1, Q.G.dec)(1, 4), (1, Q.G.upper)(27, 4), (1, Q.G.upper)(31, 2), (1, Q.G.upper)(1, 4),
    (1, Q.L.wrap)(1, 4), (1, Q.L.wrap)(27, 4), (1, Q.L.wrap)(31, 2)];
  try { out.push((1, Q.G.host)(1), (1, Q.G.host)(2), (1, Q.G.host)(3)); } catch (e) { out.push("no-host"); }
  return out.join("|");
}
globalThis.__out = (function () { var require = function () { return { hostname: function () { return "h"; } }; }; return F(); })();
`;

test('decoders in scope objects are inlined; behaviour unchanged', async () => {
  const expected = await run(PROGRAM);
  const r = await inlineScopeDecoderCalls(PROGRAM, sandbox);
  const by = Object.fromEntries(r.decoders.map((d) => [d.key, d]));
  assert.equal(by['G.dec']?.inlined, 3, JSON.stringify(r.decoders));
  assert.match(r.code, /\["http:\/\/c2\.example\.invalid\/", "gate", "http", "GATE", "Y\/", "HTTP",/);
  assert.equal(by['G.upper']?.inlined, 3, 'needs the get-global helper');
  assert.match(by['G.upper']!.reason, /global accessor\(s\) G\.getGlobal replaced by safe builtins/);
  assert.equal(by['L.wrap']?.inlined, 3, 'local helper bound through the enclosing scope root');
  assert.match(r.code, /"http!"/);
  assert.equal(by['G.host']?.inlined, 0);
  assert.match(by['G.host']!.reason, /impure \(require\)/);
  assert.equal(await run(r.code), expected);
});

test('stateful scope decoders are not inlined', async () => {
  const code = `function F(R = { G: {} }) {
  var n = 0;
  R.G.tick = function (a) { return a + (n++); };
  return [(1, R.G.tick)(10), (1, R.G.tick)(20), (1, R.G.tick)(30)].join(",");
}
globalThis.__out = F();`;
  const r = await inlineScopeDecoderCalls(code, sandbox);
  assert.equal(r.changed, false);
  assert.match(r.decoders[0]!.reason, /impure \(n\)|order-dependent/);
});

test('js-confuser: flattening + string concealing + global concealing', { timeout: 120_000 }, async () => {
  const src = `function cfg(n) { var h = ["https://c2-one.example.invalid/api", "https://c2-two.example.invalid/x"]; var o = []; for (var i = 0; i < n; i++) o.push(h[i % 2] + "?id=" + i); return o; }
globalThis.__out = cfg(3).join(";") + "|" + String.fromCharCode(72, 105) + "|" + Math.max(3, 9);`;
  const obf = ((await JsConfuser.obfuscate(src, { target: 'browser', controlFlowFlattening: true, stringConcealing: true, globalConcealing: true } as never)) as unknown as { code: string }).code;
  const expected = await run(src);
  const u = await unflattenStateMachines(obf, sandbox);
  const d = await inlineDecoderCalls(u.code, sandbox);
  const s = await inlineScopeDecoderCalls(d.code, sandbox);
  assert.ok(s.decoders.some((x) => x.inlined > 0), JSON.stringify(s.decoders));
  assert.equal(await run(s.code), expected);
});

test('a table reassigned after its definition (destructuring) is not trusted', async () => {
  const code = `function F(R = { G: {} }) {
  R.G.tab = "abcdef";
  R.G.dec = function (a, b) { return R.G.tab.slice(a, a + b); };
  [R.G.tab] = ["UVWXYZ"];
  return [(1, R.G.dec)(0, 2), (1, R.G.dec)(2, 2), (1, R.G.dec)(4, 2)].join(",");
}
globalThis.__out = F();`;
  const expected = await run(code);
  const r = await inlineScopeDecoderCalls(code, sandbox);
  assert.equal(await run(r.code), expected);
  assert.doesNotMatch(r.code, /"ab"/, 'the stale table must not be used');
});

test('identical definition text with different local helpers is refused', async () => {
  const code = `function A(R = { G: {} }) { function h(x) { return "A" + x; } R.G.d = function (x) { return h(x); }; }
function B(R = { G: {} }) { function h(x) { return "B" + x; } R.G.d = function (x) { return h(x); }; }
var root = { G: {} }; A(root); B(root);
globalThis.__out = [(1, root.G.d)(1), (1, root.G.d)(2), (1, root.G.d)(3)].join(",");`;
  const expected = await run(code);
  const r = await inlineScopeDecoderCalls(code, sandbox);
  assert.equal(await run(r.code), expected);
  assert.equal(r.changed, false);
});

test('a helper re-declared with a different body is not resolved to the first declaration', async () => {
  // Hoisting: the second h (and dec) win at run time, so dec(1) is "B1" although Babel binds the first h.
  const code = `function F(R = { G: {} }) {
  function h(x) { return "A" + x; }
  function dec(x) { return h(x); }
  var a = [dec(1), dec(2)];
  function h(x) { return "B" + x; }
  function dec(x) { return h(x); }
  return a.join(",");
}
globalThis.__out = F();`;
  const expected = await run(code);
  const r = await inlineScopeDecoderCalls(code, sandbox);
  assert.equal(await run(r.code), expected);
  assert.doesNotMatch(r.code, /"A1"/);
});
