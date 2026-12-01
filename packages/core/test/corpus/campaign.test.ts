// End-to-end regression on the real campaign (corpus/campaign-eth-deaddrop.json). Skips when samples are absent.
// Inputs are original files only; the batch must find the XOR keys itself and decrypt the later stages.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { before, describe, test } from 'node:test';
import { analyzeBatch, type Report } from '../../src/index.ts';

interface Expect {
  indicators?: string[];
  families?: string[];
  captures?: { kind: string; executed: boolean; size: number; sha256?: string }[];
  iocs?: Record<string, string[]>;
  keyCandidates?: string[];
  decryptedSha256?: string;
  unsupported?: string[];
  rules?: string[];
  strings?: string[];
  decoders?: { name: string; inlined: number }[];
}
interface Entry { id: string; path: string; sha256: string; parent?: string; key?: string; expect: Expect }

const manifest = JSON.parse(fs.readFileSync(new URL('../../../../corpus/campaign-eth-deaddrop.json', import.meta.url), 'utf8')) as { samples: Entry[] };
const available = manifest.samples.filter((s) => fs.existsSync(s.path));
const skip = available.length !== manifest.samples.length ? 'campaign samples not available' : false;

describe('campaign-eth-deaddrop', { skip, timeout: 600_000 }, () => {
  let reports: Map<string, Report>;
  const get = (id: string) => reports.get(manifest.samples.find((s) => s.id === id)!.path)!;
  const allCode = (r: Report) => r.layers.map((l) => l.code).join('\n');

  before(async () => {
    reports = await analyzeBatch(manifest.samples.map((s) => s.path)); // no keys given: they must be discovered
  });

  for (const s of manifest.samples) {
    test(s.id, () => {
      const r = get(s.id);
      const e = s.expect;
      assert.ok(r.layers.length > 0, `no layers; errors: ${r.errors.join(' | ')}`);
      assert.equal(r.sample.sha256, s.sha256);
      if (s.key) assert.equal(r.sample.lineage?.key, s.key, 'decrypted with the expected key');
      if (e.decryptedSha256) assert.equal(r.layers[0]!.sha256, e.decryptedSha256, 'decrypted layer hash');
      for (const id of e.indicators ?? []) assert.ok(r.triage.indicators.some((i) => i.id === id), `indicator ${id}`);
      const families = new Set(r.layers.flatMap((l) => l.triage?.families.map((f) => f.id) ?? []));
      for (const f of e.families ?? []) assert.ok(families.has(f as never), `family ${f}; got ${[...families].join(',')}`);
      for (const u of e.unsupported ?? []) assert.ok(r.summary.unsupported.includes(u as never), `unsupported ${u}; got ${r.summary.unsupported.join(',')}`);
      for (const c of e.captures ?? []) {
        const hit = r.unwrap.flatMap((u) => u.captures).find((x) => x.kind === c.kind && x.executed === c.executed && x.body.length === c.size);
        assert.ok(hit, `capture ${c.kind} executed=${c.executed} size=${c.size}`);
        if (c.sha256) assert.ok(r.layers.some((l) => l.sha256 === c.sha256), `layer with sha256 ${c.sha256}`);
      }
      // Stop-after-capture: only input/container/decrypt layers are ever run in the sandbox.
      for (const u of r.unwrap) {
        const kind = r.layers.find((l) => l.id === u.layer)?.kind ?? '';
        assert.ok(!kind.startsWith('unwrap-'), `captured layer ${u.layer} (${kind}) was executed by the unwrapper`);
      }
      // The input's own top level may run in the isolate until its first host call, which halts it:
      // so at most one host call per unwrap run, and captured bodies that were not executed never make any.
      for (const u of r.unwrap) assert.ok(u.hostCalls.length <= 1, `${u.layer}: more than one host call: ${u.hostCalls.map((h) => h.api).join(',')}`);
      if (e.captures?.some((c) => !c.executed)) {
        const calls = r.unwrap.flatMap((u) => u.hostCalls.map((h) => `${h.api}(${h.args.join(',')})`));
        assert.ok(!calls.some((h) => /child_process|https?\b/.test(h)), `captured payload must not start: ${calls.join(' ')}`);
      }
      for (const [type, values] of Object.entries(e.iocs ?? {})) {
        const got = new Set(r.summary.iocs.filter((i) => i.type === type).map((i) => i.value));
        for (const v of values) assert.ok(got.has(v), `ioc ${type} ${v}; got ${[...got].slice(0, 20).join(' ')}`);
      }
      for (const k of e.keyCandidates ?? []) assert.ok(r.summary.keyCandidates.includes(k), `key candidate ${k}`);
      for (const rule of e.rules ?? []) assert.ok(r.summary.hits.some((h) => h.rule.startsWith(rule)), `rule ${rule}*; got ${r.summary.hits.map((h) => h.rule).join(',')}`);
      for (const d of e.decoders ?? []) {
        const step = r.steps.find((st) => st.step === 'decoders' && st.detail?.startsWith(`${d.name}: ${d.inlined}/`));
        assert.ok(step, `decoder ${d.name} inlined ${d.inlined}; steps: ${r.steps.filter((st) => st.step === 'decoders').map((st) => st.detail).join(' | ')}`);
      }
      const code = allCode(r);
      for (const str of e.strings ?? []) assert.ok(code.includes(str), `string ${str} visible in some layer`);
    });
  }
});
