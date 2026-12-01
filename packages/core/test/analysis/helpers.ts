import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { analyzeCode, loadRules, type Rule } from '../../src/analysis/index.ts';
import type { LayerAnalysis } from '../../src/types.ts';

export const here = path.dirname(fileURLToPath(import.meta.url));
export const repo = path.resolve(here, '../../../..');
export const fixtures = path.join(here, 'fixtures');

let cached: Rule[] | undefined;
export function repoRules(): Rule[] {
  cached ??= loadRules([path.join(repo, 'rules')]);
  return cached;
}

export function analyze(code: string, dialect: 'jscript' | 'node' | 'browser' | 'unknown' = 'unknown', rules = repoRules()): LayerAnalysis {
  return analyzeCode(code, 'L0', { rules, dialect });
}

/** Read a sample file as data (never executed). Returns undefined when absent so the test can skip. */
export function readIfExists(p: string): string | undefined {
  return fs.existsSync(p) ? fs.readFileSync(p, 'utf8') : undefined;
}

export function iocValues(a: LayerAnalysis, type: string): string[] {
  return a.iocs.filter((i) => i.type === type).map((i) => i.value);
}

export function ruleIds(a: LayerAnalysis): Set<string> {
  return new Set(a.hits.map((h) => h.rule));
}
