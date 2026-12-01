// Ingest: bytes -> one or more JS scripts. Static only: text decoding, containers (.wsf/.hta/.html/.jse/JSON),
// npm packages (dir / .tgz, in memory), XOR transport decryption with candidate keys. Never executes code.
import { createHash } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { lstat, stat, readFile } from 'node:fs/promises';
import { basename, extname, join } from 'node:path';
import { gunzipSync } from 'node:zlib';
import type { Indicator, IngestOptions, IngestResult, IngestedScript } from '../types.ts';
import { looksLikeJs } from '../triage/parse.ts';
import { extractHtml, extractJse, extractJson, extractWsf, sniffHtml, sniffWsf } from './containers.ts';
import { ingestPackage, readPackageDir, readPackageTar, type PackageFiles } from './npm.ts';
import { findEncodedBlocks } from './jscript-encode.ts';
import { binaryRatio, decodeText, isBinaryText, paddingIndicator } from './text.ts';
import { rankXorKeys } from './xor.ts';

export { decodeJScriptEncode, encodeJScriptEncode, findEncodedBlocks } from './jscript-encode.ts';
export { decodeText, measurePadding, paddingIndicator, sniffUtf16 } from './text.ts';
export { rankXorKeys, xorBytes } from './xor.ts';

export const DEFAULT_MAX_BYTES = 32 * 1024 * 1024;
const MAX_GUNZIP_BYTES = 128 * 1024 * 1024;

function sha256(bytes: Uint8Array): string {
  return createHash('sha256').update(bytes).digest('hex');
}

function extOf(name: string | undefined): string {
  if (!name) return '';
  const n = name.toLowerCase();
  if (n.endsWith('.tar.gz')) return '.tar.gz';
  return extname(n);
}

function nameHint(ext: string): IngestedScript['dialectHint'] {
  if (ext === '.jse' || ext === '.wsf' || ext === '.hta' || ext === '.wsh') return 'jscript';
  if (ext === '.html' || ext === '.htm' || ext === '.xhtml') return 'browser';
  if (ext === '.mjs' || ext === '.cjs') return 'node';
  return undefined;
}

interface TextOutcome {
  scripts: IngestedScript[];
  indicators: Indicator[];
  error?: string;
  /** 'plain' when no container format was recognised. */
  format: 'plain' | 'wsf' | 'html' | 'json' | 'jse' | 'vbs';
}

/** Classify decoded text and extract scripts. */
function processText(text: string, ext: string, candidateKeys: string[] | undefined): TextOutcome {
  if (ext === '.vbs' || ext === '.vbe') {
    return { scripts: [], indicators: [{ id: 'vbscript-file', detail: `${ext} file (VBScript is not analysed)`, severity: 'medium' }], error: 'VBScript input, not JavaScript', format: 'vbs' };
  }
  if (ext === '.wsf' || (ext !== '.hta' && ext !== '.html' && ext !== '.htm' && sniffWsf(text))) {
    const r = extractWsf(text);
    return { ...r, format: 'wsf', error: r.scripts.length ? undefined : 'wsf without JScript blocks' };
  }
  if (ext === '.hta' || ext === '.html' || ext === '.htm' || ext === '.xhtml' || sniffHtml(text)) {
    const r = extractHtml(text, ext === '.hta');
    return { ...r, format: 'html', error: r.scripts.length ? undefined : 'html without inline JS' };
  }
  const t = text.trimStart();
  if (ext === '.json' || t.startsWith('{') || t.startsWith('[')) {
    let parsed: unknown;
    let ok = false;
    try {
      parsed = JSON.parse(text);
      ok = parsed !== null && typeof parsed === 'object';
    } catch {
      ok = false;
    }
    if (ok) {
      const r = extractJson(parsed, candidateKeys);
      return { ...r, format: 'json', error: r.scripts.length ? undefined : 'json without embedded JS' };
    }
  }
  if (text.includes('#@~^')) {
    const r = extractJse(text);
    if (r.indicators.some((i) => i.id === 'jscript-encode')) {
      // A plain JS file that merely carries an encoded block (e.g. a string literal written to disk as .jse)
      // stays an 'input' layer; the decoded blocks are added as extra container scripts.
      if (ext !== '.jse' && looksLikeJs(text)) {
        const blocks = findEncodedBlocks(text);
        const scripts: IngestedScript[] = [{ code: text, kind: 'input', via: 'input', dialectHint: nameHint(ext) }];
        blocks.forEach((b, i) => scripts.push({ code: b.decoded, kind: 'container', via: `embedded jscript.encode #${i + 1}`, dialectHint: 'jscript' }));
        const indicators: Indicator[] = [{ id: 'embedded-jscript-encode', detail: `${blocks.length} screnc block(s) embedded in otherwise valid JS`, severity: 'medium' }];
        return { scripts, indicators, format: 'plain' };
      }
      return { ...r, format: 'jse' };
    }
  }
  return { scripts: [{ code: text, kind: 'input', via: 'input', dialectHint: nameHint(ext) }], indicators: [], format: 'plain' };
}

function addPadding(scripts: IngestedScript[], indicators: Indicator[]): void {
  for (const s of scripts) {
    const ind = paddingIndicator(s.code, scripts.length > 1 ? s.via : undefined);
    if (ind) indicators.push(ind);
  }
}

function tryXor(bytes: Uint8Array, ext: string, keys: string[]): { scripts: IngestedScript[]; indicators: Indicator[]; key: string } | null {
  for (const cand of rankXorKeys(bytes, keys)) {
    const { key, decoded: dec } = cand;
    const inner = processText(dec.text, ext === '.raw' || ext === '.bin' ? '' : ext, undefined);
    if (inner.scripts.length === 0) continue;
    if (inner.format === 'plain' && !looksLikeJs(dec.text, { allowErrors: true })) continue;
    const scripts = inner.scripts.map((s) => ({ ...s, kind: 'decrypt' as const, via: inner.format === 'plain' ? `xor key=${key}` : `xor key=${key} > ${s.via}` }));
    return { scripts, indicators: inner.indicators, key };
  }
  return null;
}

function isTar(bytes: Uint8Array): boolean {
  return bytes.length >= 512 && Buffer.from(bytes.buffer, bytes.byteOffset + 257, 5).toString('latin1') === 'ustar';
}

function packageResult(base: IngestResult, files: PackageFiles): IngestResult {
  const r = ingestPackage(files);
  base.scripts = r.scripts;
  base.indicators.push({ id: 'npm-package', detail: `npm package: ${r.scripts.length} script(s)`, severity: 'info' }, ...r.indicators);
  addPadding(r.scripts.filter((s) => s.entryPoint), base.indicators);
  if (r.error) base.error = r.error;
  else if (r.scripts.length === 0) base.error = 'npm package without JS files';
  return base;
}

/** Turn raw bytes into one or more JS scripts (text decoding, containers, transport decryption). Never executes code. */
export function ingestBytes(bytes: Uint8Array, opts: IngestOptions = {}): IngestResult {
  const maxBytes = opts.maxBytes ?? DEFAULT_MAX_BYTES;
  const base: IngestResult = { sha256: sha256(bytes), size: bytes.length, encoding: 'binary', hadBom: false, scripts: [], indicators: [] };
  if (opts.name !== undefined) base.name = opts.name;
  if (bytes.length > maxBytes) {
    base.error = `input too large: ${bytes.length} bytes > max ${maxBytes}`;
    return base;
  }
  if (bytes.length === 0) {
    base.error = 'empty input';
    return base;
  }
  const ext = extOf(opts.name);

  // npm tarballs / gzip
  if (bytes[0] === 0x1f && bytes[1] === 0x8b) {
    let raw: Uint8Array;
    try {
      raw = new Uint8Array(gunzipSync(bytes, { maxOutputLength: MAX_GUNZIP_BYTES }));
    } catch (e) {
      base.error = `gzip: ${(e as Error).message}`;
      return base;
    }
    if (!isTar(raw)) {
      base.indicators.push({ id: 'gzip-input', detail: 'gzip stream that is not a tar archive', severity: 'low' });
      const inner = ingestBytes(raw, { ...opts, maxBytes, name: opts.name?.replace(/\.gz$/i, '') });
      return { ...inner, sha256: base.sha256, size: base.size, indicators: [...base.indicators, ...inner.indicators], scripts: inner.scripts.map((s) => ({ ...s, kind: 'container', via: `gunzip > ${s.via}` })) };
    }
    try {
      return packageResult(base, readPackageTar(raw));
    } catch (e) {
      base.error = (e as Error).message;
      return base;
    }
  }
  if (isTar(bytes)) {
    try {
      return packageResult(base, readPackageTar(bytes));
    } catch (e) {
      base.error = (e as Error).message;
      return base;
    }
  }

  const dec = decodeText(bytes);
  let controlChars = false;
  if (isBinaryText(dec.text) && binaryRatio(dec.text) < 0.25 && looksLikeJs(dec.text)) controlChars = true; // valid JS with raw control chars
  if (!controlChars && isBinaryText(dec.text)) {
    const keys = opts.candidateKeys ?? [];
    const x = keys.length ? tryXor(bytes, ext, keys) : null;
    if (x) {
      base.scripts = x.scripts;
      base.indicators.push({ id: 'xor-transport', detail: `input is XOR-encrypted; decrypted with candidate key ${JSON.stringify(x.key)}`, severity: 'medium' }, ...x.indicators);
      addPadding(base.scripts, base.indicators);
      return base;
    }
    base.indicators.push({
      id: 'non-text-input',
      detail: keys.length ? `binary input; none of ${keys.length} candidate key(s) produced JS` : 'binary input; no candidate keys given',
      severity: 'medium',
    });
    base.error = 'not text; no candidate key decrypted it';
    return base;
  }

  base.encoding = dec.encoding;
  base.hadBom = dec.hadBom;
  if (dec.encoding === 'utf-16le' || dec.encoding === 'utf-16be') {
    base.indicators.push({ id: 'utf16-encoded', detail: `${dec.encoding}${dec.hadBom ? ' with BOM' : ' without BOM'}`, severity: dec.hadBom ? 'low' : 'medium' });
  }
  if (controlChars) base.indicators.push({ id: 'control-chars', detail: `${Math.round(binaryRatio(dec.text) * 1000) / 10}% raw control characters in otherwise valid JS`, severity: 'low' });
  const out = processText(dec.text, ext, opts.candidateKeys);
  base.scripts = out.scripts;
  base.indicators.push(...out.indicators);
  if (out.error) base.error = out.error;
  addPadding(base.scripts, base.indicators);
  return base;
}

/**
 * File or directory (npm package dir / .tgz). For a package directory, `sha256` is the hash of a manifest
 * (`<path>\0<sha256 of file>\n`, sorted, package.json included) and `size` the total bytes read.
 */
export async function ingestPath(path: string, opts: IngestOptions = {}): Promise<IngestResult> {
  const maxBytes = opts.maxBytes ?? DEFAULT_MAX_BYTES;
  let st;
  try {
    st = await stat(path);
  } catch (e) {
    return { sha256: '', size: 0, name: opts.name ?? basename(path), encoding: 'binary', hadBom: false, scripts: [], indicators: [], error: `cannot read ${path}: ${(e as Error).message}` };
  }
  if (st.isDirectory()) {
    const name = opts.name ?? basename(path);
    const base: IngestResult = { sha256: '', size: 0, name, encoding: 'utf-8', hadBom: false, scripts: [], indicators: [] };
    let hasPkg = false;
    try {
      hasPkg = (await lstat(join(path, 'package.json'))).isFile();
    } catch {
      hasPkg = false;
    }
    if (!hasPkg) {
      base.error = 'directory without package.json';
      return base;
    }
    let files: PackageFiles;
    try {
      files = await readPackageDir(path);
    } catch (e) {
      base.error = (e as Error).message;
      return base;
    }
    const manifest = [['package.json', files.pkgJson] as const, ...files.files.entries()]
      .map(([p, b]) => `${p}\0${sha256(b)}\n`)
      .sort()
      .join('');
    base.sha256 = createHash('sha256').update(manifest).digest('hex');
    base.size = files.pkgJson.length + [...files.files.values()].reduce((a, b) => a + b.length, 0);
    return packageResult(base, files);
  }
  const name = opts.name ?? basename(path);
  if (st.size > maxBytes) {
    const h = createHash('sha256');
    await new Promise<void>((res, rej) => {
      createReadStream(path).on('data', (c) => h.update(c)).on('end', () => res()).on('error', rej);
    });
    return { sha256: h.digest('hex'), size: st.size, name, encoding: 'binary', hadBom: false, scripts: [], indicators: [], error: `input too large: ${st.size} bytes > max ${maxBytes}` };
  }
  const bytes = new Uint8Array(await readFile(path));
  return ingestBytes(bytes, { ...opts, name });
}
