// Check 6: dynamic layer unwrapping inside isolated-vm.
// The sample runs ONLY inside an isolate: no Node APIs, require/module are inert stubs, no network/fs.
// Function/eval are hooked so every dynamically compiled body is recorded before it runs.
// Usage: node 08-unwrap.mjs <sample> <outdir>
import ivm from 'isolated-vm';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { SANDBOX_GLOBALS } from './sandbox-globals.mjs';

const [samplePath, outDir] = process.argv.slice(2);
const src = fs.readFileSync(samplePath, 'utf8');

const prelude = `
const __layers = [];
const __RealFunction = Function;
const __realEval = eval;
const __record = (kind, body, args) => { __layers.push({ kind, args: args.map(String), body: String(body) }); };
const HookedFunction = function (...a) {
  const body = a.length ? a[a.length - 1] : '';
  __record('Function', body, a.slice(0, -1));
  return __RealFunction(...a);
};
HookedFunction.prototype = __RealFunction.prototype;
Object.defineProperty(__RealFunction.prototype, 'constructor', { value: HookedFunction });
globalThis.Function = HookedFunction;
globalThis.eval = function (s) { __record('eval', s, []); return __realEval(s); };
const __inert = new Proxy(function () {}, { get: (t, k) => (k === Symbol.toPrimitive ? () => '' : __inert), apply: () => __inert, construct: () => __inert });
globalThis.global = globalThis;
globalThis.require = function (m) { __record('require', m, []); return __inert; };
globalThis.module = { exports: {} };
globalThis.process = __inert;
`;

const isolate = new ivm.Isolate({ memoryLimit: 256 });
const ctx = await isolate.createContext();
await ctx.eval(SANDBOX_GLOBALS);
await ctx.eval(prelude + "\n;void 0;");
let runError = null;
try {
  await ctx.eval(src + '\n;void 0;', { timeout: 15000, filename: 'file:///sample.js' });
} catch (e) { runError = e.message; }
let layers = [];
try { layers = await ctx.eval('JSON.stringify(__layers)', { copy: true, timeout: 2000 }).then(JSON.parse); }
catch (e) { runError = (runError ?? '') + ' | could not read layers: ' + e.message; }
if (!isolate.isDisposed) isolate.dispose();

fs.mkdirSync(outDir, { recursive: true });
console.log(`run error: ${runError ?? 'none'}`);
layers.forEach((l, i) => {
  const sha = crypto.createHash('sha256').update(l.body).digest('hex');
  if (l.kind !== 'require') fs.writeFileSync(path.join(outDir, `layer${i}.${l.kind}.js`), l.body);
  console.log(`#${i} ${l.kind} args=${JSON.stringify(l.args)} len=${l.body.length} sha256=${sha}\n   ${l.body.slice(0, 160).replace(/\s+/g, ' ')}`);
});
