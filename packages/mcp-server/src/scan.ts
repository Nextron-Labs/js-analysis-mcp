// Time-boxed execution of scan jobs in a worker thread (see scan-worker.ts).
import { Worker } from 'node:worker_threads';
import type { ScanJob } from './scan-worker.ts';

const WORKER = new URL('./scan-worker.ts', import.meta.url);

export function runScan<T>(job: ScanJob, budgetMs: number): Promise<T> {
  return new Promise((resolve, reject) => {
    const w = new Worker(WORKER, { workerData: job, resourceLimits: { maxOldGenerationSizeMb: 512 } });
    const timer = setTimeout(() => {
      void w.terminate();
      reject(new Error(`pattern took longer than ${budgetMs / 1000} s and was stopped (catastrophic backtracking?). Narrow the pattern or pass layer_id.`));
    }, budgetMs);
    w.once('message', (m: { ok: boolean; value?: T; error?: string }) => {
      clearTimeout(timer);
      void w.terminate();
      if (m.ok) resolve(m.value as T);
      else reject(new Error(m.error));
    });
    w.once('error', (e) => { clearTimeout(timer); reject(e); });
    w.once('exit', (code) => { clearTimeout(timer); if (code !== 0) reject(new Error(`scan worker exited with code ${code}`)); });
  });
}
