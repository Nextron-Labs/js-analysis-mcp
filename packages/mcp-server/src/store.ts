// Sample store: reports in memory, persisted to disk (report.json + layers/) so they survive server restarts.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { writeReport, type Layer, type Report } from '@jsa/core';

export const sampleIdOf = (r: Report): string => r.sample.sha256.slice(0, 16);

export function defaultStoreDir(): string {
  if (process.env['JSA_STORE_DIR']) return path.resolve(process.env['JSA_STORE_DIR']);
  const base = process.env['XDG_CACHE_HOME'] || path.join(os.homedir(), '.cache');
  return path.join(base, 'jsa', 'store');
}

/** Full reports kept in memory (each holds all layer code); older ones are reloaded from disk on demand. */
const MAX_CACHED_REPORTS = 20;

export interface SampleMeta { id: string; name?: string; size: number; createdAt: string; layers: number }

export class SampleStore {
  readonly dir: string;
  private readonly reports = new Map<string, Report>(); // LRU: Map keeps insertion order
  private readonly meta = new Map<string, SampleMeta>();

  constructor(dir = defaultStoreDir()) {
    this.dir = dir;
    fs.mkdirSync(dir, { recursive: true });
  }

  put(report: Report): string {
    const id = sampleIdOf(report);
    this.save(report);
    this.remember(id, report);
    return id;
  }

  /** Persist a report (pass the object you changed: the cache may have evicted it meanwhile). */
  save(report: Report): void {
    const id = sampleIdOf(report);
    writeReport(report, path.join(this.dir, id));
    this.meta.set(id, metaOf(id, report));
  }

  private remember(id: string, report: Report): void {
    this.reports.delete(id);
    this.reports.set(id, report);
    while (this.reports.size > MAX_CACHED_REPORTS) this.reports.delete(this.reports.keys().next().value!);
  }

  /** Number of full reports currently held in memory (for tests and diagnostics). */
  get cachedReports(): number {
    return this.reports.size;
  }

  /** In memory, or loaded from disk (layer code is read back from layers/). */
  get(id: string): Report | undefined {
    if (!/^[0-9a-f]{16}$/.test(id)) return undefined;
    const cached = this.reports.get(id);
    if (cached) {
      this.remember(id, cached);
      return cached;
    }
    const dir = path.join(this.dir, id);
    const file = path.join(dir, 'report.json');
    if (!fs.existsSync(file)) return undefined;
    type StoredLayer = Omit<Layer, 'code'> & { codeFile: string };
    const raw = JSON.parse(fs.readFileSync(file, 'utf8')) as Omit<Report, 'layers'> & { layers: StoredLayer[] };
    const layers: Layer[] = raw.layers.map(({ codeFile, ...l }) => {
      // Only files that writeReport created: layers/<id>.<kind>.js (never follow paths out of the sample dir).
      if (!/^layers[\\/][\w.-]+\.js$/.test(codeFile)) throw new Error(`invalid codeFile in ${file}: ${codeFile}`);
      return { ...l, code: fs.readFileSync(path.join(dir, codeFile), 'utf8') };
    });
    const report: Report = { ...raw, layers };
    this.remember(id, report);
    return report;
  }

  /** Metadata only: never loads layer code. */
  list(): SampleMeta[] {
    for (const d of fs.existsSync(this.dir) ? fs.readdirSync(this.dir) : []) {
      if (!/^[0-9a-f]{16}$/.test(d) || this.meta.has(d)) continue;
      try {
        const raw = JSON.parse(fs.readFileSync(path.join(this.dir, d, 'report.json'), 'utf8')) as Pick<Report, 'sample' | 'createdAt' | 'layers'>;
        this.meta.set(d, metaOf(d, raw));
      } catch {
        /* not a report directory */
      }
    }
    return [...this.meta.values()].sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  }
}

function metaOf(id: string, r: Pick<Report, 'sample' | 'createdAt' | 'layers'>): SampleMeta {
  return { id, name: r.sample.name, size: r.sample.size, createdAt: r.createdAt, layers: r.layers.length };
}
