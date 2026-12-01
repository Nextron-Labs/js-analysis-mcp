import { test } from 'node:test';
import assert from 'node:assert/strict';
import { checkPurity } from '../../src/sandbox/purity.ts';

test('purity: decoder using only String/arguments is pure', () => {
  const r = checkPurity('function', [], 'var s = ""; for (var i = 0; i < arguments.length; i++) s += String.fromCharCode(arguments[i]); return s;');
  assert.equal(r.pure, true, r.reason);
  assert.deepEqual(r.globals, ['String', 'arguments']);
});

test('purity: host identifiers are impure', () => {
  for (const body of ['return require("fs")', 'process.exit()', 'return new Date()', 'eval("1")', 'return Function("x")', 'WScript.Echo(1)']) {
    assert.equal(checkPurity('function', [], body).pure, false, body);
  }
});

test('purity: parameters and locals are not free; implicit globals are', () => {
  assert.equal(checkPurity('function', ['a', 'b'], 'var c = a + b; return c;').pure, true);
  assert.equal(checkPurity('function', ['a,b'], 'return a + b;').pure, true);
  const r = checkPurity('function', [], 'foo = 1;');
  assert.equal(r.pure, false);
  assert.ok(r.globals.includes('foo'));
});

test('purity: parameter defaults are checked', () => {
  assert.equal(checkPurity('function', ['a = require("fs")'], 'return a').pure, false);
});

test('purity: wrapper breakout and parse errors are impure', () => {
  assert.equal(checkPurity('function', [], '}); require("x"); (function(){').pure, false);
  assert.equal(checkPurity('function', [], 'return (').pure, false);
  assert.equal(checkPurity('script', [], 'var x = ;').pure, false);
});

test('purity: scripts (eval/timer bodies)', () => {
  assert.equal(checkPurity('script', [], 'var k = [1,2].map(function (x) { return x * 2 }); k.join(",")').pure, true);
  assert.equal(checkPurity('script', [], 'new ActiveXObject("WScript.Shell")').pure, false);
});

test('purity: async / generator bodies use the matching wrapper', () => {
  assert.equal(checkPurity('function', [], 'yield 1', 'GeneratorFunction').pure, true);
  assert.equal(checkPurity('function', [], 'await 1', 'AsyncFunction').pure, true);
  assert.equal(checkPurity('function', [], 'yield 1').pure, false); // `yield 1` is a syntax error in a plain function
});
