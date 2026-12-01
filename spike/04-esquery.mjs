// Check 4: esquery selectors work on oxc-parser's ESTree output (as a basis for YAML AST rules).
import { parseSync, visitorKeys } from 'oxc-parser';
import esquery from 'esquery';
import fs from 'node:fs';

const rules = {
  'ActiveX ProgID': 'NewExpression[callee.name="ActiveXObject"] > Literal.arguments',
  'WScript.Shell.Run': 'CallExpression[callee.property.name=/^(Run|Exec)$/]',
  'Registry Run key': 'CallExpression[callee.property.name="RegWrite"] > Literal.arguments[value=/CurrentVersion\\\\Run/i]',
  'require child_process': 'CallExpression[callee.name="require"][arguments.0.value="child_process"]',
  'secret file read': 'CallExpression[callee.property.name=/^readFileSync$/] BinaryExpression > Literal[value=/\\.(npmrc|ssh)/]',
  'network request': 'CallExpression[callee.object.name=/^https?$/][callee.property.name="request"]',
  'process.env': 'MemberExpression[object.name="process"][property.name="env"]',
};

for (const file of ['out/wsh-dropper.heavy.webcrack.js', 'out/node-stealer.heavy.webcrack.js']) {
  const code = fs.readFileSync(file, 'utf8');
  for (const preserveParens of [true, false]) {
    const { program } = parseSync(file, code, { sourceType: 'script', preserveParens });
    const line = (off) => code.slice(0, off).split('\n').length;
    const hits = [];
    for (const [name, sel] of Object.entries(rules)) {
      let matches, err;
      try { matches = esquery.query(program, sel, { visitorKeys, fallback: (n) => visitorKeys[n.type] ?? [] }); } catch (e) { err = e.message; }
      if (err) hits.push(`${name}: ERROR ${err}`);
      else if (matches.length) hits.push(`${name}: ${matches.map((m) => `L${line(m.start)} ${code.slice(m.start, m.end).slice(0, 50)}`).join(' ; ')}`);
    }
    console.log(`\n${file} (preserveParens=${preserveParens})\n  ${hits.join('\n  ')}`);
  }
}
