// Runs agent-supplied patterns (regex search, esquery selectors) off the main thread, so a catastrophic pattern can be
// terminated without freezing the MCP server. Static only: sample code is searched/parsed, never executed.
import { parentPort, workerData } from 'node:worker_threads';
import { queryAst } from '@jsa/core/query';

export type ScanJob =
  | { kind: 'search'; layers: { id: string; code: string }[]; pattern: string; flags: string; max: number }
  | { kind: 'query'; code: string; selector: string; max: number };

function search(job: Extract<ScanJob, { kind: 'search' }>) {
  const re = new RegExp(job.pattern, job.flags);
  const matches: { layer: string; line: number; column: number; snippet: string }[] = [];
  let total = 0;
  for (const l of job.layers) {
    let lineNo = 1;
    let lineStart = 0;
    let scanned = 0;
    re.lastIndex = 0;
    for (let m = re.exec(l.code); m; m = re.exec(l.code)) {
      if (m[0] === '') re.lastIndex++;
      total++;
      if (matches.length >= job.max) continue;
      for (let k = l.code.indexOf('\n', scanned); k !== -1 && k < m.index; k = l.code.indexOf('\n', k + 1)) { lineNo++; lineStart = k + 1; }
      scanned = m.index;
      matches.push({ layer: l.id, line: lineNo, column: m.index - lineStart + 1, snippet: l.code.slice(Math.max(0, m.index - 80), m.index + m[0].length + 80) });
    }
  }
  return { total, matches };
}

const job = workerData as ScanJob;
try {
  parentPort!.postMessage({ ok: true, value: job.kind === 'search' ? search(job) : queryAst(job.code, job.selector, job.max) });
} catch (e) {
  parentPort!.postMessage({ ok: false, error: (e as Error).message });
}
