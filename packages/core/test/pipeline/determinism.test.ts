import assert from 'node:assert/strict';
import { test } from 'node:test';
import { analyzeBytes } from '../../src/index.ts';

// Several Function layers and a nested static one: processed concurrently, ids and order must not depend on timing.
const body = (n: number) => `var s${n} = "http://host${n}.example.invalid/p"; Function("x", "var inner${n} = 'nested static layer number ${n} with enough length';")();`;
const sample = [1, 2, 3, 4].map((n) => `Function(${JSON.stringify(body(n))})();`).join('\n');

test('layer ids and order are stable across runs', { timeout: 120_000 }, async () => {
  const shape = async () => (await analyzeBytes(new TextEncoder().encode(sample), { name: 'd.js' })).layers.map((l) => `${l.id}:${l.kind}:${l.sha256.slice(0, 8)}`);
  const a = await shape();
  const b = await shape();
  assert.deepEqual(a, b);
  assert.ok(a.length >= 9, a.join(' '));
  assert.ok(a.some((x) => /^L0\.\d+\.\d+/.test(x)), 'nested ids exist');
});
