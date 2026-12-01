// npm packages: directory with package.json, or .tgz/.tar (extracted in memory).
// Scripts: lifecycle hooks (`node <file>` -> that file, `node -e "<code>"` -> inline code), main, bin,
// and every other .js/.cjs/.mjs file (capped). Symlinks are never followed.
import { lstat, readdir, readFile } from 'node:fs/promises';
import { join } from 'node:path';
import type { Indicator, IngestedScript } from '../types.ts';
import { readTar, normaliseArchivePath } from './tar.ts';
import { decodeText, isBinaryText } from './text.ts';

export const NPM_MAX_FILES = 500;
export const NPM_MAX_BYTES = 20 * 1024 * 1024;
const MAX_WALK_ENTRIES = 50_000;

const LIFECYCLE = ['preinstall', 'install', 'postinstall', 'prepare', 'preuninstall', 'uninstall', 'postuninstall', 'prepublish', 'preprepare', 'postprepare'];
const INSTALL_HOOKS = new Set(['preinstall', 'install', 'postinstall', 'prepare']);
const JS_EXT = /\.(c|m)?js$/i;

export interface PackageFiles {
  /** package-relative path -> bytes */
  files: Map<string, Uint8Array>;
  pkgJson: Uint8Array;
  truncated: boolean;
  notes: Indicator[];
}

export interface PackageIngest {
  scripts: IngestedScript[];
  indicators: Indicator[];
  error?: string;
}

interface PkgJson {
  name?: unknown;
  main?: unknown;
  bin?: unknown;
  scripts?: unknown;
}

interface LifecycleRef {
  hook: string;
  command: string;
  file?: string; // package-relative path (unresolved)
  inline?: string;
}

/** Parse `node [flags] <file>` and `node -e "<code>"` / `--eval` / `-p` out of a lifecycle command. */
export function parseLifecycle(hook: string, command: string): LifecycleRef[] {
  const refs: LifecycleRef[] = [];
  // split on shell separators (approximate; quoted separators are rare in lifecycle scripts)
  for (const part of command.split(/\s*(?:&&|\|\||;|\|)\s*/)) {
    const toks = tokenize(part.trim());
    const ni = toks.findIndex((t) => /^(node|nodejs|node\.exe)$/i.test(t) || /[\\/]node(\.exe)?$/i.test(t));
    if (ni < 0) continue;
    for (let i = ni + 1; i < toks.length; i++) {
      const t = toks[i]!;
      if (t === '-e' || t === '--eval' || t === '-p' || t === '--print') {
        const code = toks[i + 1];
        if (code !== undefined) refs.push({ hook, command, inline: code });
        break;
      }
      const eq = /^(--eval|--print)=(.*)$/s.exec(t);
      if (eq) {
        refs.push({ hook, command, inline: eq[2]! });
        break;
      }
      if (t.startsWith('-')) {
        if (/^(-r|--require|--import|--loader|--experimental-loader)$/.test(t)) i++; // option with a value
        continue;
      }
      refs.push({ hook, command, file: t });
      break;
    }
  }
  return refs;
}

function tokenize(s: string): string[] {
  const out: string[] = [];
  let i = 0;
  while (i < s.length) {
    while (i < s.length && /\s/.test(s[i]!)) i++;
    if (i >= s.length) break;
    let tok = '';
    while (i < s.length && !/\s/.test(s[i]!)) {
      const c = s[i]!;
      if (c === '"' || c === "'") {
        i++;
        while (i < s.length && s[i] !== c) {
          if (c === '"' && s[i] === '\\' && i + 1 < s.length) {
            tok += s[i + 1];
            i += 2;
            continue;
          }
          tok += s[i];
          i++;
        }
        i++;
      } else {
        tok += c;
        i++;
      }
    }
    out.push(tok);
  }
  return out;
}

function resolveIn(files: Set<string>, ref: string): string | null {
  const base = normaliseArchivePath(ref.replace(/^\.\//, ''));
  if (base === null) return null;
  for (const cand of [base, `${base}.js`, `${base}.cjs`, `${base}.mjs`, `${base}/index.js`]) if (files.has(cand)) return cand;
  return null;
}

/** Package-relative candidate paths a lifecycle script/main/bin may reference (for reading outside the JS walk). */
function referencedPaths(pkg: PkgJson): string[] {
  const out: string[] = [];
  const add = (p: unknown): void => {
    if (typeof p !== 'string') return;
    const n = normaliseArchivePath(p.replace(/^\.\//, ''));
    if (n) out.push(n, `${n}.js`, `${n}/index.js`);
  };
  add(typeof pkg.main === 'string' ? pkg.main : 'index.js');
  if (typeof pkg.bin === 'string') add(pkg.bin);
  else if (pkg.bin && typeof pkg.bin === 'object') for (const v of Object.values(pkg.bin)) add(v);
  if (pkg.scripts && typeof pkg.scripts === 'object') {
    for (const [hook, cmd] of Object.entries(pkg.scripts as Record<string, unknown>)) {
      if (typeof cmd !== 'string') continue;
      for (const r of parseLifecycle(hook, cmd)) if (r.file) add(r.file);
    }
  }
  return out;
}

function priority(p: string, refs: Set<string>): number {
  if (refs.has(p)) return 0;
  if (p.split('/').includes('node_modules')) return 2;
  return 1;
}

/** Read a package directory (no symlink following, caps enforced while walking). */
export async function readPackageDir(root: string, maxPkgJsonBytes = 4 * 1024 * 1024): Promise<PackageFiles> {
  const notes: Indicator[] = [];
  const pjStat = await lstat(join(root, 'package.json'));
  if (!pjStat.isFile() || pjStat.size > maxPkgJsonBytes) throw new Error('package.json is not a regular file or too large');
  const pkgJson = new Uint8Array(await readFile(join(root, 'package.json')));
  let pkg: PkgJson = {};
  try {
    pkg = JSON.parse(decodeText(pkgJson).text) as PkgJson;
  } catch {
    /* reported by caller */
  }
  const refs = new Set(referencedPaths(pkg));
  const candidates: { rel: string; size: number }[] = [];
  let symlinks = 0;
  let walked = 0;
  let truncated = false;
  const stack: string[] = [''];
  while (stack.length) {
    const rel = stack.pop()!;
    let names: string[];
    try {
      names = await readdir(join(root, rel));
    } catch {
      continue;
    }
    names.sort();
    for (const name of names) {
      if (++walked > MAX_WALK_ENTRIES) {
        truncated = true;
        break;
      }
      if (name === '.git') continue;
      const r = rel ? `${rel}/${name}` : name;
      let st;
      try {
        st = await lstat(join(root, r));
      } catch {
        continue;
      }
      if (st.isSymbolicLink()) {
        symlinks++;
        continue;
      }
      if (st.isDirectory()) stack.push(r);
      else if (st.isFile() && (JS_EXT.test(name) || refs.has(r))) candidates.push({ rel: r, size: st.size });
    }
  }
  if (symlinks) notes.push({ id: 'npm-symlink-skipped', detail: `${symlinks} symlink(s) not followed`, severity: 'low' });
  candidates.sort((a, b) => priority(a.rel, refs) - priority(b.rel, refs) || a.rel.localeCompare(b.rel));
  const files = new Map<string, Uint8Array>();
  let total = 0;
  for (const c of candidates) {
    if (files.size >= NPM_MAX_FILES || total + c.size > NPM_MAX_BYTES) {
      truncated = true;
      continue;
    }
    files.set(c.rel, new Uint8Array(await readFile(join(root, c.rel))));
    total += c.size;
  }
  return { files, pkgJson, truncated, notes };
}

/** Read a package from a (gunzipped) tar buffer. */
export function readPackageTar(tar: Uint8Array): PackageFiles {
  const all = readTar(tar, { maxFiles: 100_000, maxTotalBytes: tar.length });
  // package root = directory of the shallowest package.json (normally 'package/')
  const pj = all.entries.filter((e) => /(^|\/)package\.json$/.test(e.path)).sort((a, b) => a.path.split('/').length - b.path.split('/').length)[0];
  if (!pj) throw new Error('tar archive has no package.json');
  const prefix = pj.path.slice(0, pj.path.length - 'package.json'.length);
  let pkg: PkgJson = {};
  try {
    pkg = JSON.parse(decodeText(pj.data).text) as PkgJson;
  } catch {
    /* reported by caller */
  }
  const refs = new Set(referencedPaths(pkg));
  const inPkg = all.entries
    .filter((e) => e.path.startsWith(prefix) && e !== pj)
    .map((e) => ({ rel: e.path.slice(prefix.length), data: e.data }))
    .filter((e) => JS_EXT.test(e.rel) || refs.has(e.rel))
    .sort((a, b) => priority(a.rel, refs) - priority(b.rel, refs) || a.rel.localeCompare(b.rel));
  const files = new Map<string, Uint8Array>();
  let total = 0;
  let truncated = all.truncated;
  for (const e of inPkg) {
    if (files.size >= NPM_MAX_FILES || total + e.data.length > NPM_MAX_BYTES) {
      truncated = true;
      continue;
    }
    files.set(e.rel, e.data);
    total += e.data.length;
  }
  return { files, pkgJson: pj.data, truncated, notes: [] };
}

/** Build scripts + indicators from package files. */
export function ingestPackage(src: PackageFiles): PackageIngest {
  const scripts: IngestedScript[] = [];
  const indicators: Indicator[] = [...src.notes];
  let pkg: PkgJson;
  try {
    pkg = JSON.parse(decodeText(src.pkgJson).text) as PkgJson;
    if (!pkg || typeof pkg !== 'object') throw new Error('not an object');
  } catch (e) {
    return { scripts, indicators, error: `invalid package.json: ${(e as Error).message}` };
  }
  const names = new Set(src.files.keys());
  const entry = new Map<string, string[]>();
  const mark = (p: string | null, ep: string): void => {
    if (!p) return;
    const l = entry.get(p) ?? [];
    if (!l.includes(ep)) l.push(ep);
    entry.set(p, l);
  };

  if (pkg.scripts && typeof pkg.scripts === 'object') {
    for (const hook of LIFECYCLE) {
      const cmd = (pkg.scripts as Record<string, unknown>)[hook];
      if (typeof cmd !== 'string') continue;
      indicators.push({
        id: 'npm-lifecycle-script',
        detail: `${hook}: ${cmd.length > 200 ? cmd.slice(0, 200) + '…' : cmd}`,
        severity: INSTALL_HOOKS.has(hook) ? 'high' : 'medium',
      });
      for (const ref of parseLifecycle(hook, cmd)) {
        if (ref.inline !== undefined) {
          scripts.push({ code: ref.inline, kind: 'container', via: `npm scripts.${hook} (inline node -e)`, dialectHint: 'node', entryPoint: `scripts.${hook}` });
          indicators.push({ id: 'npm-lifecycle-inline-code', detail: `${hook}: node -e with ${ref.inline.length} chars`, severity: 'high' });
        } else if (ref.file) {
          const r = resolveIn(names, ref.file);
          if (r) mark(r, `scripts.${hook}`);
          else indicators.push({ id: 'npm-lifecycle-missing-file', detail: `${hook}: ${ref.file} not found in package`, severity: 'low' });
        }
      }
    }
  }
  mark(resolveIn(names, typeof pkg.main === 'string' ? pkg.main : 'index.js'), 'main');
  const pkgName = typeof pkg.name === 'string' ? pkg.name.replace(/^@[^/]+\//, '') : 'bin';
  if (typeof pkg.bin === 'string') mark(resolveIn(names, pkg.bin), `bin.${pkgName}`);
  else if (pkg.bin && typeof pkg.bin === 'object') {
    for (const [k, v] of Object.entries(pkg.bin as Record<string, unknown>)) if (typeof v === 'string') mark(resolveIn(names, v), `bin.${k}`);
  }

  // entry points first, then other files in path order
  const order = [...src.files.keys()].sort((a, b) => (entry.has(a) ? 0 : 1) - (entry.has(b) ? 0 : 1) || a.localeCompare(b));
  let binarySkipped = 0;
  for (const p of order) {
    const bytes = src.files.get(p)!;
    const dec = decodeText(bytes);
    if (isBinaryText(dec.text)) {
      binarySkipped++;
      continue;
    }
    const s: IngestedScript = { code: dec.text, kind: 'container', via: `npm ${p}`, dialectHint: 'node', packagePath: p };
    const eps = entry.get(p);
    if (eps) s.entryPoint = eps.join(',');
    scripts.push(s);
  }
  if (binarySkipped) indicators.push({ id: 'npm-binary-js', detail: `${binarySkipped} .js file(s) are not text`, severity: 'medium' });
  if (src.truncated) indicators.push({ id: 'npm-truncated', detail: `package exceeds caps (${NPM_MAX_FILES} files / ${NPM_MAX_BYTES} bytes); some files skipped`, severity: 'low' });
  return { scripts, indicators };
}
