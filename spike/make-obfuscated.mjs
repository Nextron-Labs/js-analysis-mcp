import JavaScriptObfuscator from 'javascript-obfuscator';
import fs from 'node:fs';
const profiles = {
  light: { compact: true, stringArray: true, stringArrayThreshold: 1 },
  rc4: { compact: true, stringArray: true, stringArrayThreshold: 1, stringArrayEncoding: ['rc4'], stringArrayRotate: true, stringArrayShuffle: true, stringArrayWrappersCount: 2, stringArrayWrappersType: 'function', splitStrings: true, splitStringsChunkLength: 5 },
  heavy: { compact: true, stringArray: true, stringArrayThreshold: 1, stringArrayEncoding: ['base64', 'rc4'], stringArrayRotate: true, stringArrayShuffle: true, stringArrayWrappersCount: 3, stringArrayWrappersChainedCalls: true, stringArrayWrappersType: 'function', controlFlowFlattening: true, controlFlowFlatteningThreshold: 1, deadCodeInjection: true, deadCodeInjectionThreshold: 0.5, numbersToExpressions: true, transformObjectKeys: true, splitStrings: true, splitStringsChunkLength: 4, identifierNamesGenerator: 'hexadecimal', seed: 1337 },
};
for (const f of ['wsh-dropper', 'node-stealer']) {
  const src = fs.readFileSync(`samples/${f}.js`, 'utf8');
  for (const [p, o] of Object.entries(profiles)) {
    const out = JavaScriptObfuscator.obfuscate(src, { ...o, seed: 1337, target: 'node' }).getObfuscatedCode();
    fs.writeFileSync(`samples/${f}.${p}.js`, out);
  }
}
