#!/usr/bin/env node
// jsa — analyse JavaScript samples. Usage: see `jsa --help`.
import fs from 'node:fs';
import path from 'node:path';
import { parseArgs } from 'node:util';
import { analyzeBatch, setMaxConcurrentUnwraps, writeReport, MAX_CONCURRENT_UNWRAPS, VERSION, type Report } from '@jsa/core';

const HELP = `jsa ${VERSION} — static-first JavaScript malware analysis

Usage:
  jsa analyze <file|dir>... [options]

Options:
  -o, --out <dir>        write <out>/<sha256-prefix>/report.json + layers/ (default: ./out)
  -k, --key <string>     XOR key candidate for non-text inputs (repeatable)
      --rules <dir>      extra rule directory (repeatable)
      --no-unwrap        do not run the sandbox unwrapper (decoder evaluation by webcrack and the
                         decoder pass still runs pure decoder code in isolated-vm)
      --max-depth <n>    max nested unwrapped layers (default 8)
      --max-unwrap-procs <n>  concurrent sandbox child processes (1-10, default 10)
      --json             print the full report(s) as JSON to stdout instead of a summary
  -h, --help

Several inputs are analysed as one batch: keys found in one sample are tried on inputs that are not text.
Sample code only ever runs inside isolated-vm: the input's top level until its first host API call, statically pure
captured bodies, and pure decoder slices. Captured bodies that use host APIs are never run.`;

function summary(file: string, r: Report, dir: string): string {
  const s = r.summary;
  const out: string[] = [];
  out.push(`\n== ${file}`);
  out.push(`   sha256 ${r.sample.sha256}  ${r.sample.size} B  ${r.sample.encoding}${r.sample.lineage ? `  decrypted with key ${JSON.stringify(r.sample.lineage.key)} (from ${r.sample.lineage.keySource ?? '?'})` : ''}`);
  out.push(`   families: ${r.triage.families.map((f) => `${f.id}${f.unsupported ? '!' : ''}(${f.confidence.toFixed(2)})`).join(', ') || '-'}   dialect: ${r.triage.dialect}`);
  if (r.triage.indicators.length) out.push(`   indicators: ${r.triage.indicators.map((i) => i.id).join(', ')}`);
  out.push(`   layers: ${r.layers.map((l) => `${l.id}<-${l.parent ?? '·'} ${l.kind}${l.executed === undefined ? '' : l.executed ? '(ran)' : '(stopped)'} ${l.size}`).join(' | ')}`);
  for (const u of r.unwrap) out.push(`   unwrap ${u.layer}: ${u.stop}, ${u.captures.length} capture(s)${u.hostCalls.length ? `, host calls: ${u.hostCalls.map((h) => `${h.api}(${h.args.join(',')})`).join(' ')}` : ''}`);
  if (s.unsupported.length) out.push(`   UNSUPPORTED obfuscation (result is partial): ${s.unsupported.join(', ')}`);
  const byType = new Map<string, string[]>();
  for (const i of s.iocs) byType.set(i.type, [...(byType.get(i.type) ?? []), i.value]);
  for (const [t, vs] of byType) out.push(`   ioc ${t.padEnd(13)} ${vs.slice(0, 12).join('  ')}${vs.length > 12 ? `  …(+${vs.length - 12})` : ''}`);
  for (const h of s.hits.slice(0, 25)) out.push(`   rule [${h.severity}] ${h.rule} ×${h.count}`);
  if (s.hits.length > 25) out.push(`   … ${s.hits.length - 25} more rules`);
  if (s.keyCandidates.length) out.push(`   key candidates: ${s.keyCandidates.map((k) => JSON.stringify(k)).join(' ')}`);
  for (const e of r.errors) out.push(`   error: ${e.split('\n')[0]}`);
  out.push(`   -> ${dir}`);
  return out.join('\n');
}

async function main(): Promise<number> {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      out: { type: 'string', short: 'o', default: 'out' },
      key: { type: 'string', short: 'k', multiple: true },
      rules: { type: 'string', multiple: true },
      'no-unwrap': { type: 'boolean', default: false },
      'max-depth': { type: 'string' },
      'max-unwrap-procs': { type: 'string' },
      json: { type: 'boolean', default: false },
      help: { type: 'boolean', short: 'h', default: false },
    },
  });
  const [cmd, ...inputs] = positionals;
  if (values.help || cmd !== 'analyze' || !inputs.length) {
    console.log(HELP);
    return values.help ? 0 : 2;
  }
  for (const p of inputs) if (!fs.existsSync(p)) { console.error(`not found: ${p}`); return 2; }
  if (values['max-unwrap-procs']) {
    const want = Number(values['max-unwrap-procs']);
    const got = setMaxConcurrentUnwraps(want);
    if (got !== want) console.error(`--max-unwrap-procs: using ${got} (allowed 1-${MAX_CONCURRENT_UNWRAPS})`);
  }

  const reports = await analyzeBatch(inputs, {
    candidateKeys: values.key,
    ruleDirs: values.rules,
    unwrap: values['no-unwrap'] ? false : {},
    maxDepth: values['max-depth'] ? Number(values['max-depth']) : undefined,
  });
  if (values.json) {
    console.log(JSON.stringify(Object.fromEntries(reports), null, 2));
    return 0;
  }
  for (const [file, r] of reports) {
    const dir = path.join(values.out!, r.sample.sha256.slice(0, 16));
    writeReport(r, dir);
    console.log(summary(file, r, dir));
  }
  return [...reports.values()].some((r) => !r.layers.length) ? 1 : 0;
}

main().then((code) => { process.exitCode = code; }, (e) => { console.error(e); process.exitCode = 1; });
