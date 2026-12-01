// Hypothesis: transformObjectKeys builds proxy objects via separate assignments; webcrack merges them only in a later
// stage (merge-object-assignments), after control-flow-object/switch already ran once. Compare heavy with/without it.
import JavaScriptObfuscator from 'javascript-obfuscator';
import { webcrack } from 'webcrack';
import ivm from 'isolated-vm';
import fs from 'node:fs';
const sandbox = async (code) => { const iso = new ivm.Isolate({ memoryLimit: 64 }); try { return await (await iso.createContext()).eval(code, { timeout: 5000, copy: true }); } finally { if (!iso.isDisposed) iso.dispose(); } };
const heavy = { compact: true, stringArray: true, stringArrayThreshold: 1, stringArrayEncoding: ['base64', 'rc4'], stringArrayRotate: true, stringArrayShuffle: true, stringArrayWrappersCount: 3, stringArrayWrappersChainedCalls: true, stringArrayWrappersType: 'function', controlFlowFlattening: true, controlFlowFlatteningThreshold: 1, deadCodeInjection: true, deadCodeInjectionThreshold: 0.5, numbersToExpressions: true, splitStrings: true, splitStringsChunkLength: 4, identifierNamesGenerator: 'hexadecimal', seed: 1337, target: 'node' };
for (const f of ['wsh-dropper', 'node-stealer']) {
  for (const tok of [true, false]) {
    const ob = JavaScriptObfuscator.obfuscate(fs.readFileSync(`samples/${f}.js`, 'utf8'), { ...heavy, transformObjectKeys: tok }).getObfuscatedCode();
    const r = (await webcrack(ob, { sandbox, jsx: false, unpack: false })).code;
    console.log(`${f} transformObjectKeys=${tok}: proxy refs left=${(r.match(/_0x\w+\.[A-Za-z]{5}\b/g) || []).length}, switch left=${r.includes('switch')}`);
  }
}
