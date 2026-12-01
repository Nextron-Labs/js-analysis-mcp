// Orchestration: ingest -> per layer: triage -> unwrap (sandbox, stop-after-capture) -> cc-on + webcrack -> analysis.
// Unwrapped bodies that were not executed become child layers and go through the same steps (up to maxDepth).
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { analyzeCode, loadRules, type Rule } from './analysis/index.ts';
import { exposeCcOn } from './deobfuscate/cc-on.ts';
import { inlineDecoderCalls } from './deobfuscate/decoders.ts';
import { extractStaticBodies } from './deobfuscate/extract.ts';
import { unflattenStateMachines } from './deobfuscate/unflatten/index.ts';
import { inlineScopeDecoderCalls } from './deobfuscate/scope-decoders.ts';
import { isWebcrackPatched, runWebcrack } from './deobfuscate/webcrack.ts';
import { ingestBytes, ingestPath } from './ingest/index.ts';
import { buildSummary, mergeIndicators } from './report.ts';
import { createSandboxEval, unwrapLayer } from './sandbox/index.ts';
import { triage } from './triage/index.ts';
import type { AnalyzeOptions, CapturedBody, DisposableSandboxEval, IngestResult, Layer, LayerKind, Report, StepLog, TriageResult, UnwrapResult } from './types.ts';

export const VERSION = '0.1.0';
export const BUILTIN_RULES_DIR = fileURLToPath(new URL('../../../rules', import.meta.url));

/** Cheap pre-check: only spend a child process on unwrapping when the code can compile code at runtime. */
/** while(dispatch) [with(...)] switch(dispatch): a flattened state machine may be present. */
const FLATTENING_HINT = /\bwhile\s*\([^)]*(?:\([^)]*\))?[^)]*\)\s*\{?\s*(?:with\s*\([^)]*\)\s*)?switch\s*\(/;

/** `(1, X.S.P)(...)`: calls through js-confuser scope-object properties. */
const SCOPE_CALL_HINT = /\(1, [\w$]+(?:\.[\w$]+|\["[\w$]+"\]){2}\)\(/;

/** `= [0, 1, "length", 63, undefined, ...]`: a duplicate-literals table (js-confuser) may be present. */
const LITERAL_TABLE_HINT = /=\s*\[(?:\s*(?:-?\d+|"[^"\n]{0,40}"|undefined)\s*,){4,}/;

const DYNAMIC_CODE_HINT = /\beval\b|\bFunction\b|constructor|\bset(?:Timeout|Interval)\b|\bexecScript\b|\.write(?:ln)?\b/;

const sha256 = (s: string) => crypto.createHash('sha256').update(s, 'utf8').digest('hex');

interface Ctx {
  opts: AnalyzeOptions;
  rules: Rule[];
  layers: Layer[];
  steps: StepLog[];
  unwrap: (UnwrapResult & { layer: string })[];
  errors: string[];
  sandbox: DisposableSandboxEval;
  seen: Set<string>; // sha256 of layer code, to avoid analysing the same body twice
  childCount: Map<string, number>; // per-parent counter for hierarchical, order-independent layer ids
}

const rulesCache = new Map<string, Rule[]>();
function getRules(dirs: string[]): Rule[] {
  const key = dirs.join('\u0000');
  let rules = rulesCache.get(key);
  if (!rules) rulesCache.set(key, (rules = loadRules(dirs)));
  return rules;
}

/**
 * Layer ids are hierarchical ('L0', 'L0.1', 'L0.1.0'): a child's id depends only on its parent and the order in which
 * that parent created it, so ids stay stable although layers are processed concurrently.
 */
function addLayer(ctx: Ctx, parent: string | null, kind: LayerKind, via: string, code: string, extra: Partial<Layer> = {}): Layer {
  const key = parent ?? '';
  const n = ctx.childCount.get(key) ?? 0;
  ctx.childCount.set(key, n + 1);
  const id = parent ? `${parent}.${n}` : `L${n}`;
  const layer: Layer = { id, parent, kind, via, sha256: sha256(code), size: code.length, code, ...extra };
  ctx.layers.push(layer);
  ctx.seen.add(layer.sha256);
  return layer;
}

function describeCapture(c: CapturedBody): string {
  const what = c.kind.replace('unwrap-', '');
  const args = c.args.length ? `(args=${JSON.stringify(c.args)})` : '';
  return `${what}${args} ${c.executed ? 'executed: ' : 'not executed: '}${c.reason}`;
}

async function timed<T>(ctx: Ctx, layer: string, step: string, fn: () => Promise<T> | T, summarize: (r: T) => Partial<StepLog>): Promise<T> {
  const t0 = performance.now();
  const r = await fn();
  ctx.steps.push({ layer, step, ms: Math.round(performance.now() - t0), changed: false, ...summarize(r) });
  return r;
}

async function processLayer(ctx: Ctx, layer: Layer, depth: number, dialectHint?: 'jscript' | 'node' | 'browser'): Promise<void> {
  const tri: TriageResult = await timed(ctx, layer.id, 'triage', () => triage(layer.code, { dialectHint }), (t) => ({
    detail: t.families.map((f) => `${f.id}${f.unsupported ? '(unsupported)' : ''}`).join(', '),
  }));
  layer.triage = tri;
  const dialect = tri.dialect === 'unknown' ? dialectHint : tri.dialect;
  const maxDepth = ctx.opts.maxDepth ?? 8;

  // 1. Dynamic layers: run in the sandbox, capture compiled bodies, never run impure ones.
  // The text hint alone misses obfuscated code (Stage 1 decodes "constructor" at runtime), so any obfuscation
  // family or a dynamic-code indicator from triage also triggers unwrapping.
  const obfuscated = tri.families.some((f) => f.id !== 'none' && f.id !== 'minified');
  const dynamicIndicator = tri.indicators.some((i) => i.id === 'dynamic-code');
  // Stop-after-capture: a captured body the sandbox refused to run is never executed later either, so
  // unwrapped layers only get static treatment below.
  const captured = layer.kind.startsWith('unwrap-');
  if (captured) {
    ctx.steps.push({ layer: layer.id, step: 'unwrap', ms: 0, changed: false, detail: 'skipped: captured body is never executed (stop-after-capture)' });
  } else if (ctx.opts.unwrap !== false && depth < maxDepth && (obfuscated || dynamicIndicator || DYNAMIC_CODE_HINT.test(layer.code))) {
    const r = await timed(ctx, layer.id, 'unwrap', () => unwrapLayer(layer.code, ctx.opts.unwrap || {}), (u) => ({
      changed: u.captures.length > 0,
      detail: `stop=${u.stop}, captures=${u.captures.length}, hostCalls=${u.hostCalls.map((h) => h.api).join(',') || 'none'}`,
      error: u.stop === 'crashed' || u.stop === 'error' ? u.error : undefined,
    }));
    ctx.unwrap.push({ ...r, layer: layer.id });
    // Create all child layers first (stable ids), then process them concurrently.
    const children: Layer[] = [];
    for (const cap of r.captures) {
      if (!cap.body.trim() || ctx.seen.has(sha256(cap.body))) continue;
      children.push(addLayer(ctx, layer.id, cap.kind, describeCapture(cap), cap.body, { executed: cap.executed, params: cap.args }));
    }
    await Promise.all(children.map(async (child) => {
      if (child.executed) {
        // A pure decoder that already ran: describe it, but there is nothing further to unwrap.
        child.triage = triage(child.code, { dialectHint: dialect });
        child.analysis = analyzeCode(child.code, child.id, { rules: ctx.rules, dialect: child.triage.dialect });
      } else {
        await processLayer(ctx, child, depth + 1, dialect);
      }
    }));
  }

  // 2. Static deobfuscation, text in / text out. Large layers take this stage one at a time (Babel ASTs of MB-sized
  // code cost GBs), so batches and parallel MCP requests cannot multiply peak memory.
  const release = layer.code.length > HEAVY_LAYER_CHARS ? await acquireHeavySlot() : () => {};
  let nested: Layer[];
  try {
    nested = await staticStage(ctx, layer, tri, dialect, depth, maxDepth);
  } finally {
    release();
  }
  // Nested layers outside the slot: a large child must not wait for the slot its parent holds.
  await Promise.all(nested.map((child) => processLayer(ctx, child, depth + 1, dialect)));
}

const HEAVY_LAYER_CHARS = 256 * 1024;
let heavyQueue: Promise<void> = Promise.resolve();
function acquireHeavySlot(): Promise<() => void> {
  let release!: () => void;
  const next = new Promise<void>((r) => (release = r));
  const ready = heavyQueue.then(() => release);
  heavyQueue = heavyQueue.then(() => next);
  return ready;
}

/** Static deobfuscation + analysis of one layer; returns nested literal-body layers still to be processed. */
async function staticStage(ctx: Ctx, layer: Layer, tri: TriageResult, dialect: 'jscript' | 'node' | 'browser' | undefined, depth: number, maxDepth: number): Promise<Layer[]> {
  let code = layer.code;
  const steps: string[] = [];
  if (/@cc_on|\/\*@|\/\/@/.test(code)) {
    const cc = await timed(ctx, layer.id, 'cc-on', () => exposeCcOn(code), (c) => ({ changed: c.changed, detail: `regions=${c.regions}` }));
    if (cc.changed) { code = cc.code; steps.push('cc-on'); }
  }
  const decoderPass = async (): Promise<boolean> => {
    const d = await timed(ctx, layer.id, 'decoders', () => inlineDecoderCalls(code, ctx.sandbox, { params: layer.params }), (r) => ({
      changed: r.changed,
      detail: r.decoders.map((x) => `${x.name}: ${x.inlined}/${x.calls} inlined, ${x.reason}`).join('; ') || 'no decoder candidates',
      error: r.error,
    }));
    if (d.changed) { code = d.code; steps.push('decoders'); }
    return d.changed;
  };
  const runCrack = async (): Promise<void> => {
    const wc = await timed(ctx, layer.id, 'webcrack', () => runWebcrack(code, ctx.sandbox), (w) => ({
      changed: w.changed,
      error: w.error,
      detail: w.bundleModules ? `bundle modules=${w.bundleModules}` : undefined,
    }));
    if (wc.changed) { code = wc.code; steps.push('webcrack'); }
  };
  // obfuscator.io string arrays are webcrack's job; other decoders are inlined first, on text close to the original,
  // so self-integrity checks over the decoder's own source still pass.
  const obfuscatorIo = tri.families.some((f) => f.id === 'obfuscator-io');
  if (!obfuscatorIo) await decoderPass();
  await runCrack();
  if (obfuscatorIo && (await decoderPass())) await runCrack();

  // Control-flow flattening and the decoders it hides feed each other: unflattening makes decoder arguments constant;
  // inlined decoders reveal property names of forwarders, which exposes argument-fed machines to the next unflattening
  // round; decoded strings make more scope-decoder calls literal. Iterate the whole group until nothing changes.
  const flattened = tri.families.some((f) => f.id === 'js-confuser' || f.id === 'state-machine') || FLATTENING_HINT.test(code);
  for (let iteration = 0; iteration < 4; iteration++) {
    let progress = false;
    if (flattened || FLATTENING_HINT.test(code)) {
      const u = await timed(ctx, layer.id, 'unflatten', () => unflattenStateMachines(code, ctx.sandbox), (r) => ({
        changed: r.changed,
        error: r.error,
        detail: r.machines.length
          ? `${r.machines.reduce((n, m) => n + m.unflattened, 0)} entr${r.machines.length === 1 ? 'y' : 'ies'} unflattened in ${r.machines.length} machine(s) (${r.machines.filter((m) => m.name.includes('argument-fed')).length} argument-fed), ${r.machines.reduce((n, m) => n + m.states, 0)} states, ${r.machines.reduce((n, m) => n + m.structured, 0)} as plain code` +
            (r.machines.some((m) => m.failures.length) ? `; not handled: ${[...new Set(r.machines.flatMap((m) => m.failures.map((f) => f.replace(/^entry \d+: /, ''))))].slice(0, 4).join('; ')}` : '')
          : 'no state machine recognised',
      }));
      if (u.changed) {
        code = u.code;
        progress = true;
        if (!steps.includes('unflatten')) steps.push('unflatten');
        await decoderPass();
        await runCrack();
      }
    }
    // String decoders kept in js-confuser scope objects (`(1, X.W3uGLN5.Kbzlwy)(859, 8)`) or local functions.
    if (flattened || SCOPE_CALL_HINT.test(code) || LITERAL_TABLE_HINT.test(code)) {
      const sd = await timed(ctx, layer.id, 'scope-decoders', () => inlineScopeDecoderCalls(code, ctx.sandbox, { params: layer.params }), (r) => ({
        changed: r.changed,
        error: r.error,
        detail: r.decoders.length
          ? r.decoders.map((d) => `${d.key}: ${d.inlined}/${d.calls}${d.inlined < d.calls ? ` (${d.reason.slice(0, 160)})` : ''}`).join('; ') +
            (r.decoders.some((d) => /global accessor/.test(d.reason)) ? '; get-global helper replaced by safe builtins' : '')
          : 'no scope-object decoder calls',
      }));
      if (sd.changed) {
        code = sd.code;
        progress = true;
        if (!steps.includes('scope-decoders')) steps.push('scope-decoders');
        await decoderPass();
        await runCrack();
      }
    }
    if (!progress) break;
  }

  // 3. Analysis of the most readable version of this layer.
  const target = code !== layer.code ? addLayer(ctx, layer.id, 'deobfuscated', steps.join(' + '), code) : layer;
  // Some markers (anti-debug, self-defending, remaining families) only become visible after deobfuscation.
  if (target !== layer) target.triage = triage(target.code, { dialectHint: dialect });
  target.analysis = await timed(ctx, target.id, 'analysis', () => analyzeCode(target.code, target.id, { rules: ctx.rules, dialect: dialect ?? 'unknown' }), (a) => ({
    detail: `iocs=${a.iocs.length}, hits=${a.hits.length}${a.parse.fallback ? ', parse fallback' : ''}`,
    error: a.parse.ok ? undefined : `${a.parse.errors.length} parse error(s)`,
  }));

  // 4. Code passed as a literal to Function/eval/timers/document.write: a nested layer, found without running anything.
  if (depth >= maxDepth) return [];
  const found = await timed(ctx, target.id, 'extract', () => extractStaticBodies(target.code), (b) => ({
    changed: b.length > 0,
    detail: b.length ? b.map((x) => `${x.sink}(${x.body.length})`).join(', ') : 'none',
  }));
  const nested: Layer[] = [];
  for (const b of found) {
    if (ctx.seen.has(sha256(b.body))) continue;
    const via = `static ${b.sink}(${b.args.length ? `args=${JSON.stringify(b.args)}, ` : ''}literal body) not executed`;
    nested.push(addLayer(ctx, target.id, b.kind, via, b.body, { executed: false, params: b.args }));
  }
  return nested;
}

function emptyTriage(size: number): TriageResult {
  return { families: [], indicators: [], stats: { size, lines: 0, maxLineLength: 0, entropy: 0 }, dialect: 'unknown' };
}

async function analyzeIngested(ing: IngestResult, opts: AnalyzeOptions): Promise<Report> {
  const ctx: Ctx = {
    opts,
    rules: getRules([BUILTIN_RULES_DIR, ...(opts.ruleDirs ?? [])]),
    layers: [],
    steps: [],
    unwrap: [],
    errors: [],
    sandbox: createSandboxEval(),
    seen: new Set(),
    childCount: new Map(),
  };
  try {
    return await runAnalysis(ctx, ing);
  } finally {
    ctx.sandbox.dispose();
  }
}

/** Natural order for hierarchical ids: L0 < L0.1 < L0.2 < L0.10 < L1. */
function compareIds(a: string, b: string): number {
  const pa = a.slice(1).split('.').map(Number);
  const pb = b.slice(1).split('.').map(Number);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    if (pa[i] === undefined) return -1;
    if (pb[i] === undefined) return 1;
    if (pa[i] !== pb[i]) return pa[i]! - pb[i]!;
  }
  return 0;
}

async function runAnalysis(ctx: Ctx, ing: IngestResult): Promise<Report> {
  if (!isWebcrackPatched()) ctx.errors.push('webcrack is not patched (run `npm install` / scripts/patch-webcrack.mjs); string-split proxy objects will survive');
  if (ing.error) ctx.errors.push(`ingest: ${ing.error}`);

  const roots = ing.scripts.map((script) => ({
    script,
    layer: addLayer(ctx, null, script.kind, script.entryPoint ? `${script.via} [${script.entryPoint}]` : script.via, script.code),
  }));
  await Promise.all(roots.map(async ({ script, layer }) => {
    try {
      await processLayer(ctx, layer, 0, script.dialectHint);
    } catch (e) {
      ctx.errors.push(`${layer.id}: ${(e as Error).stack ?? e}`);
    }
  }));
  // Concurrency makes completion order random; present everything in id order.
  ctx.layers.sort((a, b) => compareIds(a.id, b.id));
  ctx.steps.sort((a, b) => compareIds(a.layer, b.layer));
  ctx.unwrap.sort((a, b) => compareIds(a.layer, b.layer));

  const root = ctx.layers.find((l) => l.parent === null);
  const rootTriage = root?.triage ?? emptyTriage(ing.size);
  const xor = ctx.layers.find((l) => l.kind === 'decrypt')?.via.match(/^xor key=(.*)$/);
  return {
    schema: 'jsa.report/1',
    tool: { name: 'jsa', version: VERSION },
    createdAt: new Date().toISOString(),
    sample: { sha256: ing.sha256, size: ing.size, name: ing.name, encoding: ing.encoding, ...(xor?.[1] ? { lineage: { key: xor[1] } } : {}) },
    triage: { ...rootTriage, indicators: mergeIndicators(ing.indicators, rootTriage.indicators) },
    layers: ctx.layers,
    steps: ctx.steps,
    unwrap: ctx.unwrap,
    summary: buildSummary(ctx.layers),
    errors: ctx.errors,
  };
}

export async function analyzeBytes(bytes: Uint8Array, opts: AnalyzeOptions = {}): Promise<Report> {
  return analyzeIngested(ingestBytes(bytes, opts), opts);
}

/** File or directory (npm package). */
export async function analyzePath(p: string, opts: AnalyzeOptions = {}): Promise<Report> {
  const name = opts.name ?? path.basename(p);
  if (fs.statSync(p).isDirectory()) return analyzeIngested(await ingestPath(p, { ...opts, name }), { ...opts, name });
  return analyzeBytes(new Uint8Array(fs.readFileSync(p)), { ...opts, name });
}

/** Promise.all with at most `limit` tasks in flight; results keep input order. */
async function mapPool<T, R>(items: T[], limit: number, fn: (item: T) => Promise<R>): Promise<R[]> {
  const out = new Array<R>(items.length);
  let next = 0;
  const worker = async () => {
    while (next < items.length) {
      const i = next++;
      out[i] = await fn(items[i]!);
    }
  };
  await Promise.all(Array.from({ length: Math.max(1, Math.min(limit, items.length)) }, worker));
  return out;
}

/**
 * Analyse several related files. Inputs that are not text are retried with key candidates found in the other
 * samples (e.g. XOR keys in Stage 2 decrypt the next stages), until no more progress is made.
 */
export async function analyzeBatch(paths: string[], opts: AnalyzeOptions = {}): Promise<Map<string, Report>> {
  const reports = new Map<string, Report>();
  const keySource = new Map<string, string>();
  for (const k of opts.candidateKeys ?? []) keySource.set(k, 'user');
  let pending = [...paths];
  let triedKeys = -1;
  while (pending.length && keySource.size !== triedKeys) {
    triedKeys = keySource.size;
    const next: string[] = [];
    const keys = [...keySource.keys()];
    // Analyse this round concurrently, then read results in input order so key attribution is deterministic.
    const round = await mapPool(pending, opts.batchConcurrency ?? 10, (p) => analyzePath(p, { ...opts, candidateKeys: keys }));
    for (const [i, p] of pending.entries()) {
      const report = round[i]!;
      reports.set(p, report);
      if (!report.layers.length) { next.push(p); continue; }
      if (report.sample.lineage) report.sample.lineage.keySource = keySource.get(report.sample.lineage.key);
      for (const k of report.summary.keyCandidates) if (!keySource.has(k)) keySource.set(k, report.sample.name ?? report.sample.sha256);
    }
    pending = next;
  }
  return reports;
}
