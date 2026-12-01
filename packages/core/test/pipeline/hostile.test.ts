import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';

const helper = fileURLToPath(new URL('./deep-input.ts', import.meta.url));

// oxc-parser 0.161 segfaults on very deep nesting; every parse goes through oxc-safe.ts to prevent that.
for (const kind of ['parens', 'brackets', 'calls', 'plus']) {
  test(`deeply nested input (${kind}) does not crash the process`, () => {
    const r = spawnSync(process.execPath, [helper, kind], { encoding: 'utf8', timeout: 240_000 });
    assert.equal(r.signal, null, `killed by ${r.signal}; stderr: ${r.stderr.slice(-300)}`);
    assert.equal(r.status, 0, `exit ${r.status}; stderr: ${r.stderr.slice(-300)}`);
    assert.doesNotThrow(() => JSON.parse(r.stdout));
  });
}
