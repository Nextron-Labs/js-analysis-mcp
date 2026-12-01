// Sandbox: isolated-vm decoder evaluator for webcrack + stop-after-capture layer unwrapping in a child process.
import { fork, type ChildProcess } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import ivm from 'isolated-vm';
import type { CapturedBody, DisposableSandboxEval, HostCall, UnwrapOptions, UnwrapResult } from '../types.ts';
import { SANDBOX_GLOBALS } from './globals.ts';
import type { UnwrapJob, WorkerMessage } from './worker.ts';

export { SANDBOX_GLOBALS } from './globals.ts';
export { checkPurity, PURE_GLOBALS, type PurityResult, type FunctionFlavor } from './purity.ts';

// In-isolate evaluator: runs `code` with indirect eval (statements + completion value, like a script) and returns a
// freshly built copy of the result made only of primitives, plain arrays and plain objects. The copy never contains
// a Proxy or other exotic object, so transferring it out with `copy: true` cannot abort the process.
const EVAL_HELPER = String.raw`
(function () {
  'use strict';
  const realEval = eval;
  const isArray = Array.isArray, keys = Object.keys, isView = ArrayBuffer.isView;
  const MAX_DEPTH = 64, MAX_NODES = 2000000;
  function sanitize(v) {
    let nodes = 0;
    const seen = new Set();
    function walk(x, depth) {
      if (++nodes > MAX_NODES) throw new Error('uncopyable result: too large');
      const t = typeof x;
      if (x === null || t === 'string' || t === 'number' || t === 'boolean' || t === 'undefined' || t === 'bigint') return x;
      if (t === 'function') throw new Error('uncopyable result: function');
      if (t === 'symbol') throw new Error('uncopyable result: symbol');
      if (depth > MAX_DEPTH) throw new Error('uncopyable result: nested too deeply');
      if (seen.has(x)) throw new Error('uncopyable result: cycle');
      seen.add(x);
      let out;
      if (isArray(x) || isView(x)) {
        const n = x.length >>> 0;
        out = new Array(n);
        for (let i = 0; i < n; i++) out[i] = walk(x[i], depth + 1);
      } else {
        out = {};
        const ks = keys(x);
        for (let i = 0; i < ks.length; i++) out[ks[i]] = walk(x[ks[i]], depth + 1);
      }
      seen.delete(x);
      return out;
    }
    return walk(v, 0);
  }
  Object.defineProperty(globalThis, '__jsa_eval', {
    value: function (code) { return sanitize(realEval(code)); }, configurable: true, enumerable: false, writable: true,
  });
})();
void 0;
`;

let liveIsolates = 0;
let peakIsolates = 0;
/** Live isolates owned by createSandboxEval evaluators (for tests and diagnostics). */
export function sandboxIsolates(reset = false): { live: number; peak: number } {
  const s = { live: liveIsolates, peak: peakIsolates };
  if (reset) peakIsolates = liveIsolates;
  return s;
}

/** In-process isolated-vm evaluator for webcrack's decoder code (memory/time limits, safe globals). */
export function createSandboxEval(opts: { timeoutMs?: number; memoryLimitMb?: number } = {}): DisposableSandboxEval {
  const timeoutMs = opts.timeoutMs ?? 5000;
  const memoryLimit = Math.max(8, opts.memoryLimitMb ?? 128);
  let isolate: ivm.Isolate | undefined;

  const evaluate = async (code: string): Promise<unknown> => {
    if (typeof code !== 'string') throw new TypeError('sandbox: code must be a string');
    if (!isolate || isolate.isDisposed) {
      if (isolate) liveIsolates--; // disposed by OOM, not via dispose()
      isolate = new ivm.Isolate({ memoryLimit });
      peakIsolates = Math.max(peakIsolates, ++liveIsolates);
    }
    const iso = isolate;
    // Fresh context per call (cheap) so globals from one sample never leak into the next; the isolate is reused.
    let ctx: ivm.Context | undefined;
    try {
      ctx = await iso.createContext();
      await ctx.eval(SANDBOX_GLOBALS, { timeout: timeoutMs });
      await ctx.eval(EVAL_HELPER, { timeout: timeoutMs });
      const fn = (await ctx.global.get('__jsa_eval', { reference: true })) as ivm.Reference<(c: string) => unknown>;
      await ctx.global.delete('__jsa_eval');
      return await fn.apply(undefined, [code], { arguments: { copy: true }, result: { copy: true }, timeout: timeoutMs });
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      if (iso.isDisposed) throw new Error(`sandbox: isolate disposed (memory limit ${memoryLimit} MB?): ${msg}`);
      throw new Error(`sandbox: ${msg}`);
    } finally {
      if (ctx && !iso.isDisposed) {
        try {
          ctx.release();
        } catch {
          /* already released */
        }
      }
    }
  };
  /** Free the isolate (its V8 heap lives outside the JS heap and is not reclaimed by GC). Idempotent. */
  const dispose = (): void => {
    if (isolate) {
      liveIsolates--;
      if (!isolate.isDisposed) {
        try {
          isolate.dispose();
        } catch {
          /* already disposed */
        }
      }
    }
    isolate = undefined;
  };
  return Object.assign(evaluate, { dispose });
}

// ---------------------------------------------------------------- concurrency limit for unwrap child processes

/** Hard upper bound on concurrent unwrap child processes (user requirement). */
export const MAX_CONCURRENT_UNWRAPS = 10;
let unwrapLimit = MAX_CONCURRENT_UNWRAPS;
let unwrapActive = 0;
let unwrapPeak = 0;
const unwrapQueue: (() => void)[] = [];

/** Set the process-wide limit of concurrent unwrap child processes (clamped to 1..MAX_CONCURRENT_UNWRAPS). */
export function setMaxConcurrentUnwraps(n: number): number {
  unwrapLimit = Math.max(1, Math.min(MAX_CONCURRENT_UNWRAPS, Math.floor(n) || 1));
  while (unwrapActive < unwrapLimit && unwrapQueue.length) {
    unwrapActive++;
    unwrapQueue.shift()!();
  }
  return unwrapLimit;
}

/** Current limiter state (for tests and diagnostics). `peak` is the highest concurrency seen since the last reset. */
export function unwrapConcurrency(reset = false): { limit: number; active: number; queued: number; peak: number } {
  const s = { limit: unwrapLimit, active: unwrapActive, queued: unwrapQueue.length, peak: unwrapPeak };
  if (reset) unwrapPeak = unwrapActive;
  return s;
}

function acquireUnwrapSlot(): Promise<void> {
  if (unwrapActive < unwrapLimit) {
    unwrapActive++;
    unwrapPeak = Math.max(unwrapPeak, unwrapActive);
    return Promise.resolve();
  }
  return new Promise((resolve) => unwrapQueue.push(() => {
    unwrapPeak = Math.max(unwrapPeak, unwrapActive);
    resolve();
  }));
}

function releaseUnwrapSlot(): void {
  // Hand the slot straight to a waiter (unwrapActive unchanged) unless the limit was lowered below the active count.
  if (unwrapQueue.length && unwrapActive <= unwrapLimit) unwrapQueue.shift()!();
  else unwrapActive--;
}

const WORKER_PATH = fileURLToPath(new URL('./worker.ts', import.meta.url));
/** Extra time over timeoutMs before the parent SIGKILLs the child (startup + isolate teardown). */
const HARD_KILL_GRACE_MS = 5000;

/** Run `code` in isolated-vm inside a CHILD PROCESS with stop-after-capture semantics. Never throws; failures are in `stop`. */
export async function unwrapLayer(code: string, opts: UnwrapOptions = {}): Promise<UnwrapResult> {
  await acquireUnwrapSlot();
  try {
    return await runUnwrapChild(code, opts);
  } finally {
    releaseUnwrapSlot();
  }
}

function runUnwrapChild(code: string, opts: UnwrapOptions): Promise<UnwrapResult> {
  const timeoutMs = opts.timeoutMs ?? 15000;
  const memoryLimitMb = Math.max(8, opts.memoryLimitMb ?? 256);
  const maxCaptures = opts.maxCaptures ?? 50;
  const started = Date.now();
  const captures: CapturedBody[] = [];
  const hostCalls: HostCall[] = [];

  return new Promise<UnwrapResult>((resolve) => {
    let settled = false;
    let child: ChildProcess | undefined;
    let stderr = '';
    let killTimer: NodeJS.Timeout | undefined;

    const finish = (stop: UnwrapResult['stop'], error?: string) => {
      if (settled) return;
      settled = true;
      if (killTimer) clearTimeout(killTimer);
      if (child && child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
      const r: UnwrapResult = { captures, hostCalls, stop, ms: Date.now() - started };
      if (error !== undefined) r.error = error;
      resolve(r);
    };

    try {
      child = fork(WORKER_PATH, [], {
        // Explicit: never inherit --test / inspector flags from the parent. isolated-vm wants --no-node-snapshot on Node >= 20.
        execArgv: ['--no-node-snapshot', '--disable-warning=ExperimentalWarning'],
        stdio: ['ignore', 'ignore', 'pipe', 'ipc'],
        serialization: 'json',
      });
    } catch (e) {
      finish('crashed', `fork failed: ${e instanceof Error ? e.message : String(e)}`);
      return;
    }

    child.stderr?.setEncoding('utf8');
    child.stderr?.on('data', (d: string) => {
      if (stderr.length < 4000) stderr += d;
    });
    child.on('error', (e) => finish('crashed', `child error: ${e.message}`));
    // 'close' (not 'exit'): fires only after stdio and the IPC channel are drained, so a final 'done' is never lost.
    child.on('close', (codeNum, signal) => {
      if (settled) return;
      const tail = stderr.trim().slice(-500);
      finish('crashed', `child exited (${signal ?? `code ${codeNum}`}) before finishing${tail ? `: ${tail}` : ''}`);
    });
    child.on('message', (raw: unknown) => {
      const msg = raw as WorkerMessage;
      if (settled || !msg || typeof msg !== 'object') return;
      switch (msg.type) {
        case 'ready': {
          const job: UnwrapJob = { type: 'job', code, timeoutMs, memoryLimitMb, maxCaptures };
          child?.send(job);
          break;
        }
        case 'capture':
          captures.push(msg.capture);
          break;
        case 'hostCall':
          hostCalls.push(msg.call);
          break;
        case 'done':
          finish(msg.stop, msg.error);
          break;
      }
    });
    killTimer = setTimeout(() => finish('timeout', `hard kill after ${timeoutMs + HARD_KILL_GRACE_MS} ms`), timeoutMs + HARD_KILL_GRACE_MS);
  });
}
