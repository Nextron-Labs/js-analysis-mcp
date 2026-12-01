import { webcrack } from 'webcrack';
import fs from 'node:fs';
const code = fs.readFileSync('out/wsh-dropper.heavy.alias-folded.js', 'utf8').replace(/var (_0x\w+) = \{/, 'const $1 = {').replace(/var (_0x1c89b2)/, 'const $1');
const r = (await webcrack(code, { jsx: false, unpack: false })).code;
console.log(r.split('\n').slice(5, 22).join('\n'));
