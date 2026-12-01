// Real-sample regression tests. Sample bytes are only read here and handed to unwrapLayer (isolate in a child process).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { unwrapLayer } from '../../src/sandbox/index.ts';

const STAGE1 = '/mnt/samplestore/b02a81974810532fff8f76903e09b20431857bfaff00f2473421f4a4fb8162b5';
const CB_RAW = '/home/nym/Downloads/fullCampaign/s4/cb.raw';
const sha256 = (s: string) => createHash('sha256').update(s, 'utf8').digest('hex');

test('real: Stage 1 unwraps to decoder (executed) + Stage 2 (captured, never run)', async (t) => {
  if (!existsSync(STAGE1)) return t.skip(`missing ${STAGE1}`);
  const r = await unwrapLayer(readFileSync(STAGE1, 'utf8'));
  assert.equal(r.stop, 'halted-after-capture', r.error);
  assert.equal(r.captures.length, 2);
  const [c0, c1] = r.captures;
  assert.equal(c0!.kind, 'unwrap-function');
  assert.equal(c0!.executed, true);
  assert.equal(c0!.body.length, 890);
  assert.equal(sha256(c0!.body), '4d04240e7a5aff96cd3b18a80a2ed183fc8d4fac5edb0984d8386eb5e83f796f');
  assert.equal(c1!.kind, 'unwrap-function');
  assert.equal(c1!.executed, false);
  assert.equal(c1!.body.length, 16674);
  assert.equal(sha256(c1!.body), '85f1406a86decd1d27e7c351200791c1d6eb69e956b6aff534fdd562145f227a');
  const apis = r.hostCalls.map((h) => h.args.join(','));
  for (const m of ['http', 'https', 'child_process']) assert.ok(!apis.includes(m), `Stage 2 must not start (${m})`);
  assert.deepEqual(r.hostCalls, []);
});

test('real: /0x/clb RAT (cb.raw, XOR key from Stage 2) yields one impure Function body', async (t) => {
  if (!existsSync(CB_RAW)) return t.skip(`missing ${CB_RAW}`);
  const raw = readFileSync(CB_RAW);
  const key = Buffer.from('q4FZkxX{!h,Sr3=@', 'latin1');
  const dec = Buffer.alloc(raw.length);
  for (let i = 0; i < raw.length; i++) dec[i] = raw[i]! ^ key[i % key.length]!;
  const r = await unwrapLayer(dec.toString('utf8'));
  assert.equal(r.captures.length, 1);
  assert.equal(r.captures[0]!.kind, 'unwrap-function');
  assert.deepEqual(r.captures[0]!.args, ['eTyqmr']);
  assert.equal(r.captures[0]!.executed, false);
  assert.equal(r.captures[0]!.body.length, 153570);
  assert.equal(r.stop, 'halted-after-capture', r.error);
});
