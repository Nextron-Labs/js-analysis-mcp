// Check 2: webcrack API on obfuscator.io output, with our own memory-limited sandbox.
// Score = how many key strings reappear as plain literals in the output.
import { webcrack } from "./node_modules/webcrack/dist/index.patched.js";
import ivm from 'isolated-vm';
import fs from 'node:fs';

let sandboxCalls = 0;
const sandbox = async (code) => {
  sandboxCalls++;
  const isolate = new ivm.Isolate({ memoryLimit: 64 });
  try {
    const ctx = await isolate.createContext();
    return await ctx.eval(code, { timeout: 5000, copy: true });
  } finally {
    if (!isolate.isDisposed) isolate.dispose();
  }
};

const markers = {
  'wsh-dropper': ['WScript.Shell', 'Scripting.FileSystemObject', 'MSXML2.ServerXMLHTTP.6.0', 'ADODB.Stream',
    'http://update-check.example.invalid/payload.bin', '%TEMP%', 'svchost_upd.exe', 'RegWrite', 'CurrentVersion\\\\Run', 'cmd.exe /c start'],
  'node-stealer': ['child_process', 'https', '.npmrc', '.ssh/id_rsa', 'whoami', 'telemetry.example.invalid', 'base64', 'readFileSync', 'execSync', 'hostname'],
};

fs.mkdirSync('out', { recursive: true });
for (const base of Object.keys(markers)) {
  for (const p of ['light', 'rc4', 'heavy']) {
    const file = `samples/${base}.${p}.js`;
    const src = fs.readFileSync(file, 'utf8');
    sandboxCalls = 0;
    const t0 = performance.now();
    let res, err;
    try { res = await webcrack(src, { sandbox, jsx: false, unpack: false }); } catch (e) { err = e; }
    const ms = Math.round(performance.now() - t0);
    if (err) { console.log(`${file}: ERROR ${err.message}`); continue; }
    fs.writeFileSync(`out/${base}.${p}.patched.js`, res.code);
    const found = markers[base].filter((m) => res.code.includes(m));
    const missing = markers[base].filter((m) => !res.code.includes(m));
    console.log(`${file}: ${found.length}/${markers[base].length} strings recovered, ${src.length}→${res.code.length} bytes, ${ms} ms, sandbox calls ${sandboxCalls}${missing.length ? `\n   missing: ${missing.join(' | ')}` : ''}`);
  }
}
