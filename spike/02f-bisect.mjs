// Bisect: which javascript-obfuscator option makes webcrack leave proxy objects / CFF behind?
import JavaScriptObfuscator from 'javascript-obfuscator';
import { webcrack } from 'webcrack';
import ivm from 'isolated-vm';
import fs from 'node:fs';
const sandbox = async (code) => { const iso = new ivm.Isolate({ memoryLimit: 64 }); try { return await (await iso.createContext()).eval(code, { timeout: 5000, copy: true }); } finally { if (!iso.isDisposed) iso.dispose(); } };
const base = { compact: true, stringArray: true, stringArrayThreshold: 1, controlFlowFlattening: true, controlFlowFlatteningThreshold: 1, seed: 1337, target: 'node' };
const extras = { rc4: { stringArrayEncoding: ['rc4'] }, rotate: { stringArrayRotate: true }, shuffle: { stringArrayShuffle: true }, wrappers: { stringArrayWrappersCount: 3, stringArrayWrappersType: 'function' }, chained: { stringArrayWrappersCount: 3, stringArrayWrappersChainedCalls: true, stringArrayWrappersType: 'function' }, deadCode: { deadCodeInjection: true, deadCodeInjectionThreshold: 0.5 }, numExpr: { numbersToExpressions: true }, split: { splitStrings: true, splitStringsChunkLength: 4 }, hexNames: { identifierNamesGenerator: 'hexadecimal' } };
const score = (r) => `proxy=${(r.match(/_0x\w+\.[A-Za-z]{5}\b/g) || []).length} switch=${r.includes('switch')}`;
for (const f of ['wsh-dropper', 'node-stealer']) {
  const src = fs.readFileSync(`samples/${f}.js`, 'utf8');
  const runs = { 'cff only': base, ...Object.fromEntries(Object.entries(extras).map(([k, v]) => [`cff+${k}`, { ...base, ...v }])) };
  for (const [name, o] of Object.entries(runs)) {
    const r = (await webcrack(JavaScriptObfuscator.obfuscate(src, o).getObfuscatedCode(), { sandbox, jsx: false, unpack: false })).code;
    console.log(`${f.padEnd(12)} ${name.padEnd(14)} ${score(r)}`);
  }
}
