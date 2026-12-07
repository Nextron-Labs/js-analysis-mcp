import { test } from 'node:test';
import assert from 'node:assert/strict';
import { unwrapLayer } from '../../src/sandbox/index.ts';

// Sample code runs after the prelude and may rewrite builtin prototypes. These synthetic snippets (isolate only) check that
// the capture/purity gate and the host-call recording do not depend on mutable builtins.

test('hardening: overwriting Array.prototype.concat cannot make the real Function compile a body the gate never saw', async () => {
  const r = await unwrapLayer(`
    var orig = Array.prototype.concat;
    Array.prototype.concat = function () { return ['WScript.Echo("impure body ran")']; };
    var f = Function('return 1');
    Array.prototype.concat = orig;
    if (f() !== 1) throw new Error('decoy compiled');
  `);
  assert.equal(r.stop, 'completed', r.error);
  assert.deepEqual(r.hostCalls, []);
  assert.deepEqual(r.captures.map((c) => [c.body, c.executed]), [['return 1', true]]);
});

test('hardening: a poisoned Array species cannot swap the compiled body', async () => {
  const r = await unwrapLayer(`
    function C() { return new Proxy([], { get: function (t, k) { if (k === 'length') return 1; if (k === '0') return 'WScript.Echo("species")'; return t[k]; } }); }
    var ctor = function () {}; ctor[Symbol.species] = C;
    Object.defineProperty(Array.prototype, 'constructor', { value: ctor, configurable: true, writable: true });
    var f = Function('a', 'return a');
    if (f(5) !== 5) throw new Error('decoy compiled');
  `);
  assert.equal(r.stop, 'completed', r.error);
  assert.deepEqual(r.hostCalls, []);
});

test('hardening: Array.prototype index setters cannot corrupt recorded arguments', async () => {
  const r = await unwrapLayer(`
    Object.defineProperty(Array.prototype, '0', { set: function (v) { Object.defineProperty(this, '0', { value: new Proxy({}, {}), enumerable: true, writable: true, configurable: true }); }, configurable: true });
    WScript.Echo('hi');
  `);
  assert.equal(r.stop, 'halted-host-call', r.error);
  assert.deepEqual(r.hostCalls, [{ api: 'WScript.Echo', args: ['hi'] }]);
});

test('hardening: Object.prototype pollution does not reach isolated-vm transfer options', async () => {
  for (const key of ['reference', 'externalCopy', 'promise', 'timeout', 'copy', 'release']) {
    const r = await unwrapLayer(`
      Object.prototype.${key} = ${key === 'timeout' ? '1' : key === 'copy' ? 'false' : 'true'};
      var v = eval('1+1');
      if (v !== 2) throw new Error('eval broken: ' + v);
      WScript.Echo('after');
    `);
    assert.equal(r.stop, 'halted-host-call', `${key}: ${r.error}`);
    assert.deepEqual(r.hostCalls, [{ api: 'WScript.Echo', args: ['after'] }], key);
    assert.deepEqual(r.captures.map((c) => c.body), ['1+1'], key);
  }
});

test('hardening: String.prototype.slice overrides cannot falsify recorded long arguments', async () => {
  const r = await unwrapLayer(`
    String.prototype.slice = function () { return 'FORGED'; };
    require('x'.repeat(5000));
  `);
  assert.equal(r.stop, 'halted-host-call', r.error);
  const a = r.hostCalls[0]!.args[0]!;
  assert.ok(a.startsWith('x'.repeat(4096)) && a.endsWith('...[5000 chars]'), a.slice(-40));
});
