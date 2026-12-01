// Child-process worker for unwrapLayer(). Forked by sandbox/index.ts; receives one job over IPC, runs the sample ONLY
// inside an isolated-vm isolate with the stop-after-capture prelude, streams captures / host calls back over IPC as
// they happen (so a crash keeps partial results), then sends 'done' and exits.
import ivm from 'isolated-vm';
import { SANDBOX_GLOBALS } from './globals.ts';
import { UNWRAP_PRELUDE } from './prelude.ts';
import { checkPurity, type FunctionFlavor } from './purity.ts';
import type { CapturedBody, HostCall, UnwrapResult } from '../types.ts';

export interface UnwrapJob {
  type: 'job';
  code: string;
  timeoutMs: number;
  memoryLimitMb: number;
  maxCaptures: number;
}

export type WorkerMessage =
  | { type: 'ready' }
  | { type: 'capture'; capture: CapturedBody }
  | { type: 'hostCall'; call: HostCall }
  | { type: 'done'; stop: UnwrapResult['stop']; error?: string };

type Stop = UnwrapResult['stop'];
type CaptureKind = CapturedBody['kind'];

function send(msg: WorkerMessage): void {
  process.send?.(msg);
}

async function runJob(job: UnwrapJob): Promise<{ stop: Stop; error?: string }> {
  const deadline = Date.now() + job.timeoutMs;
  const remaining = () => Math.max(1, deadline - Date.now());
  let haltStop: Stop | undefined;
  let haltDetail: string | undefined;
  let captureCount = 0;
  const purityCache = new Map<string, { pure: boolean; reason: string }>();

  const setHalt = (stop: Stop, detail?: string) => {
    if (haltStop === undefined) {
      haltStop = stop;
      haltDetail = detail;
    }
  };

  // Host dispatcher called synchronously from inside the isolate. Arguments arrive copied; result is copied back.
  const dispatch = (op: string, a: unknown, b: unknown, c: unknown, d: unknown): string | undefined => {
    if (op === 'capture') {
      const kind = String(a) as CaptureKind;
      const args = Array.isArray(b) ? b.map(String) : [];
      const body = String(c);
      if (captureCount >= job.maxCaptures) {
        setHalt('halted-after-capture', `maxCaptures (${job.maxCaptures}) reached`);
        return 'halt';
      }
      captureCount++;
      let executed = false;
      let reason: string;
      if (kind === 'unwrap-write') {
        reason = 'document.write output is recorded, not interpreted';
      } else {
        const flavor: FunctionFlavor =
          d === 'AsyncFunction' || d === 'GeneratorFunction' || d === 'AsyncGeneratorFunction' ? d : 'Function';
        const key = `${kind === 'unwrap-function' ? flavor : 'script'}\u0000${args.join('\u0000')}\u0000${body}`;
        let p = purityCache.get(key);
        if (!p) {
          p = checkPurity(kind === 'unwrap-function' ? 'function' : 'script', args, body, flavor);
          purityCache.set(key, p);
        }
        executed = p.pure;
        reason = p.pure ? p.reason : `${p.reason}; not executed (stop-after-capture)`;
      }
      send({ type: 'capture', capture: { kind, args, body, executed, reason } });
      if (kind === 'unwrap-write') return 'record';
      return executed ? 'run' : 'stub';
    }
    if (op === 'hostcall') {
      const call: HostCall = { api: String(a), args: Array.isArray(b) ? b.map(String) : [] };
      send({ type: 'hostCall', call });
      setHalt('halted-host-call', `host call ${call.api}`);
      return undefined;
    }
    if (op === 'halt') {
      setHalt(String(a) as Stop, b === undefined ? undefined : String(b));
      return undefined;
    }
    return undefined;
  };

  const isolate = new ivm.Isolate({ memoryLimit: job.memoryLimitMb });
  let runError: string | undefined;
  let timedOut = false;
  try {
    const ctx = await isolate.createContext();
    const jail = ctx.global;
    await ctx.eval(SANDBOX_GLOBALS, { timeout: 5000 });
    await jail.set('__jsa_host', new ivm.Reference(dispatch));
    await ctx.eval(UNWRAP_PRELUDE, { timeout: 5000 });
    const runRef = (await jail.get('__jsa_run', { reference: true })) as ivm.Reference<(code: string) => void>;
    const drainRef = (await jail.get('__jsa_drain', { reference: true })) as ivm.Reference<() => void>;
    await jail.delete('__jsa_run');
    await jail.delete('__jsa_drain');

    const classify = (e: unknown) => {
      const msg = e instanceof Error ? e.message : String(e);
      if (/timed out/i.test(msg)) timedOut = true;
      runError = msg;
    };
    // The run function evaluates the code with the (pre-hook) indirect eval and returns undefined, so the
    // completion value never leaves the isolate.
    try {
      await runRef.apply(undefined, [job.code], { arguments: { copy: true }, timeout: remaining() });
    } catch (e) {
      classify(e);
    }
    if (haltStop === undefined && runError === undefined) {
      try {
        await drainRef.apply(undefined, [], { timeout: remaining() });
      } catch (e) {
        classify(e);
      }
    }
  } catch (e) {
    runError = e instanceof Error ? e.message : String(e);
  } finally {
    if (!isolate.isDisposed) isolate.dispose();
  }

  if (haltStop !== undefined) {
    const err = haltStop === 'error' || haltDetail?.startsWith('maxCaptures') ? haltDetail : undefined;
    return err ? { stop: haltStop, error: err } : { stop: haltStop };
  }
  if (timedOut) return { stop: 'timeout', error: runError };
  if (runError !== undefined) return { stop: 'error', error: runError };
  return { stop: 'completed' };
}

if (process.send) {
  process.on('message', (msg: unknown) => {
    const job = msg as UnwrapJob;
    if (!job || job.type !== 'job') return;
    runJob(job)
      .catch((e: unknown): { stop: Stop; error?: string } => ({ stop: 'error', error: e instanceof Error ? e.message : String(e) }))
      .then((r) => {
        // Disconnect only after the final message is flushed; the parent also kills us on 'done'.
        process.send?.({ type: 'done', ...r } satisfies WorkerMessage, undefined, {}, () => process.disconnect?.());
      });
  });
  send({ type: 'ready' });
}
