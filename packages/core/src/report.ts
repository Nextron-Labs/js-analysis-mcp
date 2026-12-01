// Report assembly and serialisation (schema jsa.report/1).
import fs from 'node:fs';
import path from 'node:path';
import type { Indicator, Layer, ObfuscationFamilyId, Report } from './types.ts';

const SEVERITY_RANK: Record<string, number> = { high: 3, medium: 2, low: 1, info: 0 };

export function buildSummary(layers: Layer[]): Report['summary'] {
  const iocs = new Map<string, { type: Report['summary']['iocs'][number]['type']; value: string; layers: Set<string> }>();
  const hits = new Map<string, { rule: string; title: string; category: string; severity: string; count: number; layers: Set<string> }>();
  const unsupported = new Set<ObfuscationFamilyId>();
  const keys = new Set<string>();
  // Unsupported obfuscation counts only where it is still present in a final layer (one without a deobfuscated
  // child): an input layer whose flattening was resolved downstream is not reported.
  const hasDeobChild = new Set(layers.filter((l) => l.kind === 'deobfuscated' && l.parent).map((l) => l.parent!));
  for (const layer of layers) {
    if (!hasDeobChild.has(layer.id)) for (const f of layer.triage?.families ?? []) if (f.unsupported) unsupported.add(f.id);
    const a = layer.analysis;
    if (!a) continue;
    for (const ioc of a.iocs) {
      const k = `${ioc.type}\u0000${ioc.value}`;
      const e = iocs.get(k) ?? { type: ioc.type, value: ioc.value, layers: new Set<string>() };
      e.layers.add(layer.id);
      iocs.set(k, e);
    }
    for (const h of a.hits) {
      const e = hits.get(h.rule) ?? { rule: h.rule, title: h.title, category: h.category, severity: h.severity, count: 0, layers: new Set<string>() };
      e.count++;
      e.layers.add(layer.id);
      hits.set(h.rule, e);
    }
    for (const k of a.keyCandidates) keys.add(k);
  }
  return {
    iocs: [...iocs.values()]
      .map((e) => ({ type: e.type, value: e.value, layers: [...e.layers] }))
      .sort((a, b) => a.type.localeCompare(b.type) || a.value.localeCompare(b.value)),
    hits: [...hits.values()]
      .map((e) => ({ ...e, layers: [...e.layers] }))
      .sort((a, b) => (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0) || b.count - a.count),
    unsupported: [...unsupported],
    keyCandidates: [...keys],
  };
}

export function mergeIndicators(...lists: Indicator[][]): Indicator[] {
  const seen = new Map<string, Indicator>();
  for (const list of lists) for (const i of list) if (!seen.has(i.id)) seen.set(i.id, i);
  return [...seen.values()];
}

/**
 * Write `report.json` plus one file per layer into `dir`. Layer code is moved out of the JSON
 * (`codeFile` instead of `code`) so reports of large samples stay readable.
 */
export function writeReport(report: Report, dir: string): { reportFile: string; layerFiles: string[] } {
  fs.mkdirSync(path.join(dir, 'layers'), { recursive: true });
  const layerFiles: string[] = [];
  const layers = report.layers.map(({ code, ...rest }) => {
    const rel = path.join('layers', `${rest.id}.${rest.kind}.js`);
    fs.writeFileSync(path.join(dir, rel), code);
    layerFiles.push(rel);
    return { ...rest, codeFile: rel };
  });
  const reportFile = path.join(dir, 'report.json');
  fs.writeFileSync(reportFile, JSON.stringify({ ...report, layers }, null, 2));
  return { reportFile, layerFiles };
}
