import assert from 'node:assert/strict';
import { test } from 'node:test';
import { extractStaticBodies } from '../../src/deobfuscate/extract.ts';

const body = 'var s = new ActiveXObject("WScript.Shell"); s.Run("cmd.exe /c whoami", 0);';

test('Function / new Function / constructor with literal bodies', () => {
  const found = extractStaticBodies(`Function("a", ${JSON.stringify(body)})(1); new Function(${JSON.stringify(body)}); [].map.constructor("x", ${JSON.stringify(body)});`);
  assert.deepEqual(found.map((f) => [f.kind, f.sink, f.args]), [
    ['unwrap-function', 'Function', ['a']],
    ['unwrap-function', 'Function', []],
    ['unwrap-function', '?.map.constructor', ['x']],
  ]);
  assert.ok(found.every((f) => f.body === body && f.executed === false));
});

test('eval, timers, document.write <script>, folded concatenation', () => {
  const found = extractStaticBodies(`eval("var s = new ActiveX" + "Object(\\"WScript.Shell\\"); s.Run(\\"calc\\");"); setTimeout(${JSON.stringify(body)}, 10); document.write("<p>x</p><script>" + ${JSON.stringify(body)} + "</script>");`);
  assert.deepEqual(found.map((f) => f.kind), ['unwrap-eval', 'unwrap-timer', 'unwrap-write']);
  assert.match(found[0]!.body, /ActiveXObject\("WScript.Shell"\)/);
});

test('ignores short bodies, computed bodies and shadowed names', () => {
  const found = extractStaticBodies(`Function("return this")(); Function(x); function f(eval){ eval(${JSON.stringify(body)}); }`);
  assert.equal(found.length, 0);
});
