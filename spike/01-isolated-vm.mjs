// Check 1: isolated-vm builds/runs on this Node, and limits + isolation behave as expected.
import ivm from 'isolated-vm';

const results = {};
const run = async (name, code, opts = {}) => {
  const isolate = new ivm.Isolate({ memoryLimit: opts.memoryLimit ?? 32 });
  const ctx = await isolate.createContext();
  const t0 = performance.now();
  try {
    const v = await ctx.eval(code, { timeout: opts.timeout ?? 500, copy: true });
    results[name] = { ok: true, value: v, ms: Math.round(performance.now() - t0) };
  } catch (e) {
    results[name] = { ok: false, error: e.message, ms: Math.round(performance.now() - t0) };
  } finally {
    if (!isolate.isDisposed) isolate.dispose();
  }
};

await run('basic', '[1+1, "a".repeat(3), String.fromCharCode(72,105), typeof atob]');
await run('no_host_globals', 'JSON.stringify({require: typeof require, process: typeof process, fetch: typeof fetch, WScript: typeof WScript})');
await run('timeout', 'while(true){}', { timeout: 200 });
await run('memory_limit', 'let a=[]; while(true) a.push("x".repeat(1e6)+Math.random());', { timeout: 10000, memoryLimit: 16 });
await run('after_oom_still_usable', '42');

console.log(`node ${process.version}`);
console.log(JSON.stringify(results, null, 2));
