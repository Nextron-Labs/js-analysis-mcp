// Capture the code webcrack sends to the sandbox for one sample (no execution of the sample outside isolated-vm).
import { webcrack } from './patched/webcrack-index.js';
import fs from 'node:fs';
const src = fs.readFileSync(process.argv[2], 'utf8');
try { await webcrack(src, { jsx: false, unpack: false, sandbox: async (code) => { fs.writeFileSync('out/vm-code.js', code); throw new Error('captured'); } }); } catch (e) { console.log(e.message); }
