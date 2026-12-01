import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import { inlineDecoderCalls } from '../../src/deobfuscate/decoders.ts';
import { createSandboxEval } from '../../src/sandbox/index.ts';

const sandbox = createSandboxEval();
after(() => sandbox.dispose());

const calls = (n: number, name = 'D') => Array.from({ length: n }, (_, i) => `out.push(${name}(${i % 3}));`).join('\n');

test('inlines a plain table decoder', async () => {
  const code = `var T = ["http://c2.example.invalid/a", "child_process", "/u/f"];\nfunction D(i){ return T[i]; }\nvar out = [];\n${calls(6)}`;
  const r = await inlineDecoderCalls(code, sandbox);
  assert.ok(r.changed, JSON.stringify(r.decoders));
  assert.match(r.code, /out\.push\("http:\/\/c2\.example\.invalid\/a"\)/);
  assert.match(r.code, /out\.push\("\/u\/f"\)/);
  assert.equal(r.decoders[0]!.inlined, 6);
});

test('decoder assigned inside an IIFE with a with-scope object (JS-Confuser shape)', async () => {
  const code = `
var D;
var lz = function(s){ return s.split("").reverse().join(""); };
(function(){
  var o = { tbl: null };
  with (o) { tbl = lz("lmth.x|ofni.elpmaxe.na|lave_ss").split("|"); D = function(i){ return tbl[i]; }; }
})();
var out = [];
${calls(9)}`;
  const r = await inlineDecoderCalls(code, sandbox);
  assert.ok(r.changed, JSON.stringify(r.decoders));
  assert.match(r.code, /out\.push\("ss_eval"\)/);
  assert.match(r.code, /out\.push\("an\.example\.info"\)/);
});

test('refuses impure slices (host API in the decoder definition)', async () => {
  const code = `function D(i){ return require("os").hostname() + i; }\nvar out=[];\n${calls(6)}`;
  const r = await inlineDecoderCalls(code, sandbox);
  assert.equal(r.changed, false);
  assert.match(r.decoders[0]!.reason, /impure.*require/);
});

test('refuses host names even inside with blocks', async () => {
  const code = `var D; var o = { process: 1 }; with (o) { D = function(i){ return process + i; }; }\nvar out=[];\n${calls(6)}`;
  const r = await inlineDecoderCalls(code, sandbox);
  assert.equal(r.changed, false);
  assert.match(r.decoders[0]!.reason, /impure.*process/);
});

test('consumers are not part of the slice (the payload never runs)', async () => {
  // The consumer statement would throw/loop if it ran; only the definition may run.
  const code = `var T=["a","b","c"]; function D(i){return T[i];}\nvar out=[];\n${calls(5)}\nwhile(true){}`;
  const r = await inlineDecoderCalls(code, sandbox);
  assert.ok(r.changed, JSON.stringify(r.decoders));
});

test('function-body layers: params are declared, top-level return is ignored', async () => {
  const code = `var T=["x1","x2","x3"]; function D(i){return T[i];}\nvar out=[];\n${calls(5)}\nreturn out;`;
  const r = await inlineDecoderCalls(code, sandbox, { params: ['eTyqmr'] });
  assert.ok(r.changed);
  assert.match(r.code, /out\.push\("x1"\)/);
});

test('non-primitive results are left alone; numbers are parenthesised when negative', async () => {
  const code = `function A(i){return [i];} function N(i){return -i;}\nvar out=[];\n${calls(5, 'A')}\n${calls(5, 'N')}`;
  const r = await inlineDecoderCalls(code, sandbox);
  assert.doesNotMatch(r.code, /out\.push\(\[/);
  assert.match(r.code, /out\.push\(\(-1\)\)/);
});

test('stateful (order-dependent) decoders are not inlined', async () => {
  // Rotates its table on every call, like an RC4 keystream: results depend on call order.
  const code = `var T=["a","b","c","d"]; function D(i){ T.push(T.shift()); return T[i]; }\nvar out=[];\n${calls(6)}`;
  const r = await inlineDecoderCalls(code, sandbox);
  assert.equal(r.changed, false);
  assert.match(r.decoders[0]!.reason, /order-dependent/);
});

test('statements without trailing semicolons do not merge in the slice', async () => {
  // In the original, `function z(){}` and the empty statement separate the array literal from the IIFE. The slice
  // drops `z`, so a plain '\n' join would turn `["p","q","r"]\n(function(){...})()` into a call of the array.
  const code = `var D\nvar T = ["p","q","r"]\nfunction z(){}\n;(function(){ D = function(i){ return T[i] } })()\nvar out=[]\n${calls(5)}`;
  const r = await inlineDecoderCalls(code, sandbox);
  assert.ok(r.changed, JSON.stringify(r.decoders));
});
