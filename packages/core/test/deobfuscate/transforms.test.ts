import assert from 'node:assert/strict';
import { test } from 'node:test';
import { buildPureSlice } from '../../src/deobfuscate/decoders.ts';
import { renameBinding, replaceText } from '../../src/deobfuscate/transforms.ts';

test('rename is scope-aware and keeps property names', () => {
  const code = 'var _0xa = 1;\nfunction f(_0xa) { return _0xa; }\nvar o = { _0xa };\nvar { _0xa: k } = o;\nconsole.log(_0xa, o._0xa);\n_0xa++;';
  const r = renameBinding(code, '_0xa', 'counter', 1);
  assert.ok('code' in r, JSON.stringify(r));
  assert.equal(r.code, 'var counter = 1;\nfunction f(_0xa) { return _0xa; }\nvar o = { _0xa: counter };\nvar { _0xa: k } = o;\nconsole.log(counter, o._0xa);\ncounter++;');
});

test('rename reports ambiguity and refuses bad names', () => {
  const code = 'var a = 1;\nfunction f(){ var a = 2; return a; }';
  const r = renameBinding(code, 'a', 'b');
  assert.ok('error' in r && /lines 1, 2/.test(r.error), JSON.stringify(r));
  assert.ok('error' in renameBinding(code, 'a', 'class', 1));
  const ok = renameBinding(code, 'a', 'inner', 2);
  assert.ok('code' in ok && ok.code.includes('var inner = 2; return inner;') && ok.code.startsWith('var a = 1;'));
});

test('replaceText checks the expected count', () => {
  assert.ok('error' in replaceText('aXbX', 'X', 'Y', 1));
  const r = replaceText('aXbX', 'X', 'Y', 2);
  assert.ok('code' in r && r.code === 'aYbY');
});

test('buildPureSlice returns the definition slice and its purity', () => {
  const code = 'var T=["a","b"]; function D(i){return T[i];}\nfunction E(){ return require("x"); }\nrun(D(0));';
  const s = buildPureSlice(code, ['D']);
  assert.ok(!('error' in s));
  assert.equal(s.statements, 2);
  assert.deepEqual(s.impure, []);
  const bad = buildPureSlice(code, ['E', 'nope']);
  assert.ok(!('error' in bad));
  assert.deepEqual(bad.impure, ['require']);
  assert.deepEqual(bad.missing, ['nope']);
});
