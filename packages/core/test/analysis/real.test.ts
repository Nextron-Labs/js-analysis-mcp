// Real campaign layers (static analysis only; files are read as text, never executed). Skips when absent.
import assert from 'node:assert/strict';
import path from 'node:path';
import { test } from 'node:test';
import { analyze, iocValues, readIfExists, repo, ruleIds } from './helpers.ts';

const CAMPAIGN = '/home/nym/Downloads/fullCampaign';
const ANSWER = readIfExists(path.join(CAMPAIGN, 'finalReport/iocs.json'));
const answer = ANSWER ? (JSON.parse(ANSWER) as { network: { domains: string[]; url_paths: string[] }; blockchain: { wallet: string } }) : undefined;

function sample(rel: string): string | undefined {
  return readIfExists(path.isAbsolute(rel) ? rel : path.join(repo, rel));
}

test('Stage 2 (sandbox-captured layer1): wallet, RPC domains, /0x paths, both XOR keys, rules', (t) => {
  const code = sample('spike/out/unwrap/s/layer1.Function.js');
  if (!code) return t.skip('sample missing');
  const a = analyze(code, 'node');
  assert.equal(a.parse.ok, true);
  assert.deepEqual(iocValues(a, 'eth-address'), ['0x1eef0849eda15d87f64e51c73c8442cf3c8bcef3']);
  for (const p of ['/0x/cls', '/0x/ls']) assert.ok(iocValues(a, 'url-path').includes(p), p);
  const rpc = ['1rpc.io', 'eth.drpc.org', 'ethereum-rpc.publicnode.com', 'eth-mainnet.public.blastapi.io', 'eth.blockscout.com'];
  for (const d of rpc) assert.ok(iocValues(a, 'domain').includes(d), d);
  if (answer) {
    assert.equal(iocValues(a, 'eth-address')[0], answer.blockchain.wallet);
    for (const d of iocValues(a, 'domain')) assert.ok(answer.network.domains.includes(d), `unexpected domain ${d}`);
    for (const p of iocValues(a, 'url-path')) assert.ok(answer.network.url_paths.includes(p), `unexpected url-path ${p}`);
  }
  assert.deepEqual(a.keyCandidates.sort(), ['q4FZkxX{!h,Sr3=@', 'y-p_>d$0B&@^1aQk'].sort());
  const ids = ruleIds(a);
  for (const id of ['node-http-request', 'common-eval', 'node-process-env-var', 'node-child-process', 'node-spawn-node-eval', 'node-detached-process', 'common-eth-rpc']) {
    assert.ok(ids.has(id), `missing ${id}`);
  }
});

test('ls loader (webcrack output): /$/boot and XOR key ThZG…', (t) => {
  const code = sample('spike/out/real/ls.webcrack.js');
  if (!code) return t.skip('sample missing');
  const a = analyze(code, 'node');
  assert.deepEqual(iocValues(a, 'url-path'), ['/$/boot']);
  assert.deepEqual(a.keyCandidates, ['ThZG+0jfXE6VAGOJ']);
  assert.ok(ruleIds(a).has('common-eval') && ruleIds(a).has('node-http-request'));
});

test('boot payload (webcrack output): C2 download paths, pypa domain, XOR key', (t) => {
  const code = sample('spike/out/real/boot.dec.webcrack.js');
  if (!code) return t.skip('sample missing');
  const a = analyze(code, 'node');
  for (const p of ['/0x/cls', '/d/7zr.exe', '/d/python.7z', '/d/python.zip', '/verify-human/']) assert.ok(iocValues(a, 'url-path').includes(p), p);
  assert.deepEqual(iocValues(a, 'domain'), ['bootstrap.pypa.io']);
  assert.deepEqual(a.keyCandidates, ['q4FZkxX{!h,Sr3=@']);
});

test('cls loader (webcrack output): next-stage paths', (t) => {
  const code = sample('spike/out/real/cls.webcrack.js');
  if (!code) return t.skip('sample missing');
  const a = analyze(code, 'node');
  for (const p of ['/0x/clb', '/0x/npm-migrate']) assert.ok(iocValues(a, 'url-path').includes(p), p);
  assert.deepEqual(a.keyCandidates, ['q4FZkxX{!h,Sr3=@']);
});

test('npm-migrate (plain JS): corpus rules node-child-process + node-fs-write, C2 IP', (t) => {
  const code = sample(path.join(CAMPAIGN, 's4/npm-migrate.raw'));
  if (!code) return t.skip('sample missing');
  const a = analyze(code, 'node');
  const ids = ruleIds(a);
  assert.ok(ids.has('node-child-process') && ids.has('node-fs-write'));
  assert.deepEqual(iocValues(a, 'ipv4'), ['95.135.181.84']);
  assert.ok(iocValues(a, 'file-path').includes('%APPDATA%/npm/node_modules/npm/bin/npm-cli.js'));
});

test('js.raw (1.4 MB inz state machine): < 1 s and low IOC noise', (t) => {
  const code = sample(path.join(CAMPAIGN, 's4/js.raw'));
  if (!code) return t.skip('sample missing');
  const a = analyze(code, 'node');
  t.diagnostic(`timing ${JSON.stringify(a.timing)} iocs=${a.iocs.length} hits=${a.hits.length}`);
  assert.equal(a.parse.ok, true);
  assert.ok(a.timing!.total < 1500, `total ${a.timing!.total} ms`); // ~0.5 s locally; slack for loaded CI machines
  assert.ok(a.iocs.length <= 5, `iocs ${a.iocs.map((i) => `${i.type}:${i.value}`).join(', ')}`);
});
