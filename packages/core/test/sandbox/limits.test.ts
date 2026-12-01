import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createSandboxEval, MAX_CONCURRENT_UNWRAPS, setMaxConcurrentUnwraps, unwrapConcurrency, unwrapLayer } from '../../src/sandbox/index.ts';

test('createSandboxEval: dispose is idempotent and the evaluator recovers afterwards', async () => {
  const sb = createSandboxEval();
  assert.equal(await sb('1 + 1'), 2);
  sb.dispose();
  sb.dispose();
  assert.equal(await sb('"a".repeat(3)'), 'aaa');
  sb.dispose();
});

test('at most 10 unwrap child processes run at once', { timeout: 180_000 }, async () => {
  assert.equal(MAX_CONCURRENT_UNWRAPS, 10);
  assert.equal(setMaxConcurrentUnwraps(50), 10, 'clamped to 10');
  unwrapConcurrency(true);
  // Each job busy-waits ~300 ms in the isolate so that the jobs overlap.
  const job = 'var t = Date.now ? 0 : 0; for (var i = 0; i < 3e7; i++) { t += i; }';
  const results = await Promise.all(Array.from({ length: 16 }, () => unwrapLayer(job, { timeoutMs: 20_000 })));
  assert.ok(results.every((r) => r.stop === 'completed'), results.map((r) => `${r.stop}:${r.error ?? ''}`).join(' '));
  const s = unwrapConcurrency();
  assert.ok(s.peak <= 10, `peak ${s.peak}`);
  assert.ok(s.peak >= 2, `jobs should overlap (peak ${s.peak})`);
  assert.equal(s.active, 0);
  assert.equal(s.queued, 0);
});

test('a lower limit is respected', { timeout: 180_000 }, async () => {
  setMaxConcurrentUnwraps(2);
  unwrapConcurrency(true);
  try {
    await Promise.all(Array.from({ length: 5 }, () => unwrapLayer('var x = 1;', { timeoutMs: 10_000 })));
    assert.ok(unwrapConcurrency().peak <= 2);
  } finally {
    setMaxConcurrentUnwraps(MAX_CONCURRENT_UNWRAPS);
  }
});
