// Patch webcrack 2.16.0: run merge-strings/dead-code in a separate pass BEFORE control-flow-object/-switch.
// Without this, javascript-obfuscator's `splitStrings` leaves proxy objects and flattened switches behind
// (see spike/FINDINGS.md §2). Idempotent; fails loudly if webcrack's code changed.
import fs from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';

const require = createRequire(import.meta.url);
// webcrack's "exports" hides package.json: resolve the entry point and walk up to the package root.
let dir = path.dirname(require.resolve('webcrack', { paths: [path.resolve('packages/core'), process.cwd()] }));
while (!fs.existsSync(path.join(dir, 'package.json'))) dir = path.dirname(dir);
const pkgPath = path.join(dir, 'package.json');
const { version } = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
const file = path.join(dir, 'dist/index.js');
const MARK = '/* jsa-patch: split control-flow pass */';
const OLD = `    state.changes += applyTransforms(
      ast,
      [merge_strings_default, dead_code_default, control_flow_object_default, control_flow_switch_default],
      { noScope: true }
    ).changes;`;
const NEW = `    ${MARK}
    state.changes += applyTransforms(ast, [merge_strings_default, dead_code_default], { noScope: true }).changes;
    state.changes += applyTransforms(ast, [control_flow_object_default, control_flow_switch_default], { noScope: true }).changes;`;

const src = fs.readFileSync(file, 'utf8');
if (src.includes(MARK)) { console.log(`webcrack ${version}: already patched`); process.exit(0); }
if (src.split(OLD).length !== 2) {
  console.error(`webcrack ${version}: patch target not found in ${file}. Re-check the fix against the new version.`);
  process.exit(1);
}
fs.writeFileSync(file, src.replace(OLD, NEW));
console.log(`webcrack ${version}: patched ${file}`);
