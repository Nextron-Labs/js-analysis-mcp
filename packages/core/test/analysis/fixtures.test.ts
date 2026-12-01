import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { test } from 'node:test';
import { analyze, fixtures, iocValues, ruleIds } from './helpers.ts';

const read = (f: string) => fs.readFileSync(path.join(fixtures, f), 'utf8');

test('synthetic WSH dropper: COM objects, execution, persistence, evasion, IOCs', () => {
  const a = analyze(read('wsh-dropper.js'), 'jscript');
  assert.equal(a.parse.ok, true);
  const ids = ruleIds(a);
  for (const id of [
    'wsh-progid-shell', // "Wscr" + "ipt.Shell" folded
    'wsh-progid-fso',
    'wsh-progid-shell-application',
    'wsh-progid-http',
    'wsh-progid-adodb-stream', // ProgID via a variable
    'wsh-progid-xmldom',
    'wsh-xmldom-base64',
    'wsh-progid-wmi',
    'wsh-progid-schedule-service',
    'wsh-wmi-av-vm-discovery',
    'wsh-sleep',
    'wsh-http-open',
    'wsh-file-write',
    'wsh-startup-folder',
    'wsh-expand-env',
    'wsh-regwrite-run-key', // sh["RegWrite"](...) bracket access
    'wsh-shell-run',
    'wsh-shellexecute-runas',
    'wsh-self-reference',
    'wsh-self-delete',
    'common-lolbin-command',
    'common-shell-download',
  ]) {
    assert.ok(ids.has(id), `missing ${id}`);
  }
  assert.ok(!ids.has('wsh-regwrite'), 'Run key must not also hit the generic RegWrite rule');
  assert.ok(!ids.has('wsh-delete-file'), 'self-delete must not also hit the generic DeleteFile rule');
  const runKey = a.hits.find((h) => h.rule === 'wsh-regwrite-run-key')!;
  assert.equal(runKey.values?.key, 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Svc');
  assert.equal(runKey.pos.line, 22);
  assert.ok(iocValues(a, 'progid').includes('Schedule.Service'));
  assert.ok(iocValues(a, 'url').includes('http://203.0.113.7:8080/gate.php?id=1'));
  assert.ok(iocValues(a, 'ipv4').includes('203.0.113.7'));
  assert.ok(iocValues(a, 'domain').includes('cdn.example.com'));
  assert.ok(iocValues(a, 'registry-key').length === 1);
  assert.ok(iocValues(a, 'file-path').includes('%APPDATA%\\Microsoft\\upd\\svc.js'));
  assert.ok(iocValues(a, 'command-line').some((c) => c.startsWith('powershell -nop')));
  assert.ok(iocValues(a, 'env-var').includes('%TEMP%'));
});

test('synthetic Node stealer: modules, exec, env, secrets, network, persistence, keys', () => {
  const a = analyze(read('node-stealer.js'), 'node');
  assert.equal(a.parse.ok, true);
  const ids = ruleIds(a);
  for (const id of [
    'node-require-alias',
    'node-require-builtin',
    'node-child-process',
    'node-require-dynamic',
    'node-require-vm',
    'node-os-recon',
    'node-process-env-all',
    'node-process-env-secret',
    'node-fs-read-sensitive',
    'node-dns-dynamic',
    'node-http-request',
    'common-fetch',
    'common-telegram-bot',
    'common-eth-rpc',
    'node-decipher',
    'node-eval-decoded-buffer',
    'node-vm-exec',
    'common-constructor-call',
    'common-timer-string',
    'node-exec',
    'common-shell-download',
    'node-spawn-node-eval',
    'node-detached-process',
    'node-fs-write-persistence',
    'node-npm-lifecycle',
    'common-xor-decode',
    'common-sensitive-path',
    'common-debugger',
  ]) {
    assert.ok(ids.has(id), `missing ${id}`);
  }
  assert.deepEqual(a.keyCandidates.sort(), ['0123456789abcdef0123456789abcdef', 'Zx9!qL2#vB7$wN4%'].sort());
  assert.deepEqual(iocValues(a, 'eth-address'), ['0x52908400098527886e0f7030069857d2e4169ee7']);
  assert.deepEqual(iocValues(a, 'btc-address'), ['1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa']);
  assert.deepEqual(iocValues(a, 'email'), ['ops@example.com']);
  const paths = iocValues(a, 'file-path');
  for (const p of ['~/.npmrc', '~/.config/solana/id.json', '~/.bashrc']) assert.ok(paths.includes(p), p);
  assert.ok(iocValues(a, 'url-path').includes('/api/v1/upload'));
  assert.ok(iocValues(a, 'url-path').includes('/$/boot'));
  assert.ok(iocValues(a, 'domain').includes('collect.example.com'));
  assert.ok(iocValues(a, 'domain').includes('api.telegram.org'));
  assert.ok(iocValues(a, 'env-var').includes('process.env.NPM_TOKEN'));
  const read1 = a.hits.find((h) => h.rule === 'node-fs-read-sensitive' && h.pos.line === 30)!;
  assert.equal(read1.values?.path, '~/.config/solana/id.json');
});
