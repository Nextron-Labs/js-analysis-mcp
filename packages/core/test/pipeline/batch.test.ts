import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import JavaScriptObfuscator from 'javascript-obfuscator';
import { analyzeBatch, sandboxIsolates } from '../../src/index.ts';

test('batch keeps at most 10 decoder isolates alive and disposes them all', { timeout: 300_000 }, async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'jsa-batch-'));
  try {
    const src = 'var u = "http://c2.example.invalid/x"; var s = new ActiveXObject("WScript.Shell"); s.Run("cmd /c whoami");';
    const paths = Array.from({ length: 24 }, (_, i) => {
      const p = path.join(dir, `s${i}.js`);
      fs.writeFileSync(p, JavaScriptObfuscator.obfuscate(src, { compact: true, stringArray: true, stringArrayThreshold: 1, seed: i + 1 }).getObfuscatedCode());
      return p;
    });
    sandboxIsolates(true);
    const reports = await analyzeBatch(paths, { unwrap: false }); // no unwrap queue to throttle anything
    const s = sandboxIsolates();
    assert.equal(reports.size, 24);
    assert.ok(s.peak <= 10, `peak ${s.peak}`);
    assert.equal(s.live, 0);
    assert.ok([...reports.values()].every((r) => r.summary.iocs.some((i) => i.value === 'http://c2.example.invalid/x')));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
