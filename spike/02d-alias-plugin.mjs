// Re-test: does webcrack finish proxy objects + CFF when a `var B = A;` alias is folded BEFORE deobfuscation
// (string array still present)? The fold runs as a webcrack plugin at the afterPrepare stage.
import { webcrack } from 'webcrack';
import ivm from 'isolated-vm';
import fs from 'node:fs';

const sandbox = async (code) => {
  const iso = new ivm.Isolate({ memoryLimit: 64 });
  try { return await (await iso.createContext()).eval(code, { timeout: 5000, copy: true }); }
  finally { if (!iso.isDisposed) iso.dispose(); }
};

// Plugin: inline `var B = A` where A and B are both identifiers bound to never-reassigned bindings.
const foldAliases = ({ types: t }) => ({
  name: 'fold-aliases',
  visitor: {
    VariableDeclarator(path) {
      const { id, init } = path.node;
      if (!t.isIdentifier(id) || !t.isIdentifier(init)) return;
      const alias = path.scope.getBinding(id.name);
      const target = path.scope.getBinding(init.name);
      if (!alias || !target || !alias.constant || !target.constant) return;
      if (!t.isObjectExpression(target.path.node.init)) return;
      for (const ref of alias.referencePaths) ref.replaceWith(t.identifier(init.name));
      path.remove();
    },
  },
});

for (const f of ['wsh-dropper.heavy', 'node-stealer.heavy']) {
  const src = fs.readFileSync(`samples/${f}.js`, 'utf8');
  const r = (await webcrack(src, { sandbox, jsx: false, unpack: false, plugins: { afterPrepare: [foldAliases] } })).code;
  fs.writeFileSync(`out/${f}.plugin.js`, r);
  console.log(`${f}: proxy refs left=${(r.match(/_0x\w+\.[A-Za-z]{5}\b/g) || []).length}, switch left=${r.includes('switch')}, ADODB literal in new ActiveXObject=${/new ActiveXObject\("ADODB\.Stream"\)/.test(r)}, npmrc concat=${/os\.homedir\(\) \+ "\/\.npmrc"/.test(r)}`);
}
