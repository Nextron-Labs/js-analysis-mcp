import { webcrack } from 'webcrack';
import fs from 'node:fs';
for (const f of ['wsh-dropper.heavy', 'node-stealer.heavy']) {
  let code = fs.readFileSync(`out/${f}.webcrack.js`, 'utf8');
  for (let i = 2; i <= 3; i++) {
    const next = (await webcrack(code, { jsx: false, unpack: false })).code;
    console.log(`${f} pass ${i}: ${next === code ? 'no change' : `changed ${code.length}→${next.length}`}`);
    code = next;
  }
  // Manually fold the alias `var B = A;` (B used, A not otherwise used) to see if webcrack then finishes.
  const m = code.match(/var (_0x\w+) = (_0x\w+);\n/);
  if (m) {
    const aliased = code.replace(m[0], '').replaceAll(m[1], m[2]);
    const r = (await webcrack(aliased, { jsx: false, unpack: false })).code;
    fs.writeFileSync(`out/${f}.alias-folded.js`, r);
    console.log(`${f} after alias fold: proxy object left=${/_0x\w+\.\w{5}\b/.test(r)}, switch left=${r.includes('switch')}`);
  }
}
