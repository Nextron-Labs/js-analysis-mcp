// Full pipeline on js-confuser output (randomised per run): the final layer must behave like the source program.
import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import JsConfuser from 'js-confuser';
import { analyzeBytes } from '../../src/index.ts';
import { createSandboxEval } from '../../src/sandbox/index.ts';

const sandbox = createSandboxEval({ timeoutMs: 20000 });
after(() => sandbox.dispose());
const run = async (code: string) => sandbox(`${code}\n;globalThis.__out`);

const SRC = `function fetchCfg(n) { var hosts = ["https://c2-one.example.invalid/api", "https://c2-two.example.invalid/x"]; var out = []; for (var i = 0; i < n; i++) out.push(hosts[i % 2] + "?id=" + i); return out; }
function label(k) { return { a: "alpha-label", b: "beta-label" }[k] || "none"; }
globalThis.__out = fetchCfg(3).join(";") + "|" + label("a") + "|" + String.fromCharCode(72, 105);`;

test('flattening + string and global concealing: deobfuscated layer behaves like the source', { timeout: 300_000 }, async () => {
  const obf = ((await JsConfuser.obfuscate(SRC, { target: 'browser', controlFlowFlattening: true, stringConcealing: true, globalConcealing: true } as never)) as unknown as { code: string }).code;
  const r = await analyzeBytes(new TextEncoder().encode(obf), { name: 'jsc.js', unwrap: false });
  const last = r.layers.filter((l) => l.kind === 'deobfuscated').at(-1);
  assert.ok(last, 'a deobfuscated layer exists');
  assert.equal(await run(last.code), await run(SRC));
  assert.ok(r.steps.some((s) => s.step === 'unflatten' && s.changed), 'unflattening ran');
});
