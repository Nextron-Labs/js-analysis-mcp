// Print a sample's top-level statements (parse only).
import { parseSync } from 'oxc-parser';
import fs from 'node:fs';
const code = fs.readFileSync(process.argv[2], 'utf8');
const { program } = parseSync('s.js', code, { sourceType: 'script' });
for (const n of program.body) console.log(`[${n.start}-${n.end}] ${n.type}: ${code.slice(n.start, n.end).slice(0, Number(process.argv[3] ?? 160)).replace(/\s+/g, ' ')}`);
