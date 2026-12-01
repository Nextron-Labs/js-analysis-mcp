import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync } from 'node:fs';
import { mkdtemp, mkdir, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { gzipSync } from 'node:zlib';
import { ingestBytes, ingestPath } from '../../src/ingest/index.ts';
import { decodeJScriptEncode, decodePayload, encodeJScriptEncode, findEncodedBlocks } from '../../src/ingest/jscript-encode.ts';
import { parseLifecycle } from '../../src/ingest/npm.ts';
import { xorBytes } from '../../src/ingest/xor.ts';

const enc = (s: string): Uint8Array => new TextEncoder().encode(s);
const sha = (s: string): string => createHash('sha256').update(s, 'utf8').digest('hex');
const ids = (r: { indicators: { id: string }[] }): string[] => r.indicators.map((i) => i.id);

const JS = 'var fs = require("fs");\nfunction main(a, b) { return a + b; }\nmain(1, 2);\n';

// ---------------------------------------------------------------- text decoding

test('plain utf-8 js -> one input script', () => {
  const r = ingestBytes(enc(JS), { name: 'a.js' });
  assert.equal(r.error, undefined);
  assert.equal(r.encoding, 'utf-8');
  assert.equal(r.hadBom, false);
  assert.equal(r.size, enc(JS).length);
  assert.equal(r.sha256, createHash('sha256').update(enc(JS)).digest('hex'));
  assert.equal(r.scripts.length, 1);
  assert.equal(r.scripts[0]!.kind, 'input');
  assert.equal(r.scripts[0]!.code, JS);
});

test('utf-8 BOM is detected and stripped', () => {
  const r = ingestBytes(new Uint8Array([0xef, 0xbb, 0xbf, ...enc(JS)]));
  assert.equal(r.encoding, 'utf-8');
  assert.equal(r.hadBom, true);
  assert.equal(r.scripts[0]!.code, JS);
});

test('utf-16le with BOM and BOM-less utf-16le/be', () => {
  const le = Buffer.from(JS, 'utf16le');
  const withBom = ingestBytes(new Uint8Array([0xff, 0xfe, ...le]), { name: 'x.js' });
  assert.equal(withBom.encoding, 'utf-16le');
  assert.equal(withBom.hadBom, true);
  assert.equal(withBom.scripts[0]!.code, JS);
  assert.ok(ids(withBom).includes('utf16-encoded'));

  const noBom = ingestBytes(new Uint8Array(le));
  assert.equal(noBom.encoding, 'utf-16le');
  assert.equal(noBom.hadBom, false);
  assert.equal(noBom.scripts[0]!.code, JS);
  assert.ok(ids(noBom).includes('utf16-encoded'));

  const be = Buffer.from(le);
  be.swap16();
  const beR = ingestBytes(new Uint8Array(be));
  assert.equal(beR.encoding, 'utf-16be');
  assert.equal(beR.scripts[0]!.code, JS);

  const beBom = ingestBytes(new Uint8Array([0xfe, 0xff, ...be]));
  assert.equal(beBom.encoding, 'utf-16be');
  assert.equal(beBom.hadBom, true);
});

test('invalid utf-8 falls back to latin1', () => {
  const bytes = new Uint8Array([...enc('var s = "caf'), 0xe9, ...enc('";\n')]);
  const r = ingestBytes(bytes);
  assert.equal(r.encoding, 'latin1');
  assert.equal(r.scripts[0]!.code, 'var s = "café";\n');
});

test('max size and empty input', () => {
  const r = ingestBytes(enc(JS), { maxBytes: 10 });
  assert.match(r.error ?? '', /too large/);
  assert.equal(r.scripts.length, 0);
  assert.match(ingestBytes(new Uint8Array(0)).error ?? '', /empty/);
});

test('whitespace padding is reported, code unchanged', () => {
  const padded = '\t'.repeat(300) + JS + ' '.repeat(400) + 'var z=1;' + '\n'.repeat(300);
  const r = ingestBytes(enc(padded));
  assert.equal(r.scripts[0]!.code, padded);
  const ind = r.indicators.find((i) => i.id === 'whitespace-padding');
  assert.ok(ind);
  assert.match(ind.detail, /leading=300/);
  assert.match(ind.detail, /trailing=300/);
  assert.match(ind.detail, /internalRuns=1/);
  assert.ok(!ids(ingestBytes(enc(JS))).includes('whitespace-padding'));
});

// ---------------------------------------------------------------- XOR transport

test('binary without keys -> error + indicator', () => {
  const bytes = xorBytes(enc(JS.repeat(20)), 'k3y!#Q');
  const r = ingestBytes(bytes);
  assert.equal(r.error, 'not text; no candidate key decrypted it');
  assert.equal(r.encoding, 'binary');
  assert.ok(ids(r).includes('non-text-input'));
});

test('XOR with candidate keys: wrong keys rejected, right key accepted', () => {
  const code = JS.repeat(30);
  const key = 'q4FZkxX{!h,Sr3=@';
  const bytes = xorBytes(enc(code), key);
  const r = ingestBytes(bytes, { candidateKeys: ['ThZG+0jfXE6VAGOJ', 'y-p_>d$0B&@^1aQk', key] });
  assert.equal(r.error, undefined);
  assert.equal(r.scripts.length, 1);
  assert.equal(r.scripts[0]!.kind, 'decrypt');
  assert.equal(r.scripts[0]!.via, `xor key=${key}`);
  assert.equal(r.scripts[0]!.code, code);
  assert.ok(ids(r).includes('xor-transport'));

  const miss = ingestBytes(bytes, { candidateKeys: ['nope', 'ThZG+0jfXE6VAGOJ'] });
  assert.equal(miss.error, 'not text; no candidate key decrypted it');
});

test('XOR: a near-miss key (one wrong char) listed first does not beat the right key', () => {
  const code = 'function add(a, b) { var r = a + b; if (r > 10) { return r - 1; } return r; }\nvar total = 0;\nfor (var i = 0; i < 10; i++) { total = add(total, i); }\n'.repeat(40);
  const key = 'q4FZkxX{!h,Sr3=@';
  const bytes = xorBytes(enc(code), key);
  for (let i = 0; i < key.length; i++) {
    const near = key.slice(0, i) + String.fromCharCode(key.charCodeAt(i) ^ 1) + key.slice(i + 1);
    const r = ingestBytes(bytes, { candidateKeys: [near, key] });
    assert.equal(r.scripts[0]?.via, `xor key=${key}`, `near-miss at ${i}`);
    assert.equal(r.scripts[0]!.code, code);
  }
});

test('valid JS with raw control characters is still text', () => {
  const code = 'var label = "tab\x01\x02\x03sep"; function f(x) { return x + 1; }\n'.repeat(5);
  const r = ingestBytes(enc(code));
  assert.equal(r.error, undefined);
  assert.equal(r.scripts[0]!.code, code);
  assert.ok(ids(r).includes('control-chars'));
});

// ---------------------------------------------------------------- JScript.Encode

test('JScript.Encode: published test vector (decode-vbe.py / Wine)', () => {
  const vec = '#@~^DgAAAA==\\ko$K6,JC\x7fV^GJqAQAAA==^#~@';
  const blocks = findEncodedBlocks(vec);
  assert.equal(blocks.length, 1);
  assert.equal(blocks[0]!.decoded, 'MsgBox "Hello"');
  assert.equal(blocks[0]!.declaredLength, 14);
  assert.equal(blocks[0]!.checksumOk, true);
  assert.equal(decodePayload('\\ko$K6,JC\x7fV^GJ').sum, 1192);
});

test('JScript.Encode: encoder round-trip incl. escapes and > 64 chars', () => {
  const plain = 'var sh = new ActiveXObject("WScript.Shell");\r\nif (a < b && c > d) { x = "u@host"; }\n\tWScript.Echo("done " + (1 > 0));\n'.repeat(3);
  const encoded = encodeJScriptEncode(plain);
  assert.ok(encoded.startsWith('#@~^') && encoded.endsWith('^#~@'));
  assert.ok(!encoded.includes('ActiveXObject'));
  const { text, blocks } = decodeJScriptEncode(`// head\n${encoded}\n// tail`);
  assert.equal(blocks.length, 1);
  assert.equal(blocks[0]!.checksumOk, true);
  assert.equal(text, `// head\n${plain}\n// tail`);
});

test('.jse file is decoded (kind container, jscript, indicator)', () => {
  const plain = 'var fso = new ActiveXObject("Scripting.FileSystemObject");\nWScript.Echo(fso);\n';
  const r = ingestBytes(enc(encodeJScriptEncode(plain)), { name: 'x.jse' });
  assert.equal(r.error, undefined);
  assert.equal(r.scripts.length, 1);
  assert.equal(r.scripts[0]!.code, plain);
  assert.equal(r.scripts[0]!.kind, 'container');
  assert.equal(r.scripts[0]!.dialectHint, 'jscript');
  assert.ok(ids(r).includes('jscript-encode'));
});

test('two encoded blocks stay separate; checksum mismatch flagged', () => {
  const a = encodeJScriptEncode('var a = 1;');
  const b = encodeJScriptEncode('var b = 2;');
  const { text, blocks } = decodeJScriptEncode(a + '\n' + b);
  assert.equal(blocks.length, 2);
  assert.equal(text, 'var a = 1;\nvar b = 2;');
  // corrupt the checksum field of the first block
  const bad = a.slice(0, -12) + 'AAAAAA==' + '^#~@';
  assert.equal(findEncodedBlocks(bad)[0]!.checksumOk, false);
});

test('plain JS carrying an encoded block keeps its input layer; decoded block added', () => {
  // pick an inner text whose encoding needs no escaping inside a "..." literal
  let inner = '';
  let blob = '';
  for (let n = 0; n < 500; n++) {
    inner = `WScript.Echo("inner${n}");`;
    blob = encodeJScriptEncode(inner);
    if (!/["\\]/.test(blob)) break;
  }
  const js = `var fso = new ActiveXObject("Scripting.FileSystemObject");\nvar f = fso.CreateTextFile("x.jse");\nf.Write("${blob}");\nf.Close();\n`;
  const r = ingestBytes(enc(js), { name: 'dropper.js' });
  assert.equal(r.scripts.length, 2);
  assert.equal(r.scripts[0]!.kind, 'input');
  assert.equal(r.scripts[0]!.code, js);
  assert.equal(r.scripts[1]!.kind, 'container');
  assert.equal(r.scripts[1]!.code, inner);
  assert.ok(ids(r).includes('embedded-jscript-encode'));
});

// ---------------------------------------------------------------- containers

test('.wsf: JScript blocks extracted, VBScript flagged, CDATA stripped, encoded block decoded', () => {
  const encBody = encodeJScriptEncode('var enc = "decoded!";');
  const wsf = `<?xml version="1.0"?>
<package>
<job id="a">
  <script language="JScript"><![CDATA[
    var sh = new ActiveXObject("WScript.Shell"); if (1 < 2) sh.Run("calc");
  ]]></script>
  <script language="VBScript">MsgBox "hi"</script>
  <script language="JScript" src="lib.js"/>
  <script language="JScript.Encode">${encBody}</script>
</job>
</package>`;
  const r = ingestBytes(enc(wsf), { name: 'x.wsf' });
  assert.equal(r.error, undefined);
  assert.equal(r.scripts.length, 2);
  assert.match(r.scripts[0]!.code, /sh\.Run\("calc"\)/);
  assert.doesNotMatch(r.scripts[0]!.code, /CDATA/);
  assert.equal(r.scripts[0]!.via, 'wsf <script> #1');
  assert.equal(r.scripts[0]!.dialectHint, 'jscript');
  assert.equal(r.scripts[1]!.code, 'var enc = "decoded!";');
  assert.ok(ids(r).includes('vbscript-block'));
  assert.ok(ids(r).includes('external-script-src'));
  assert.ok(ids(r).includes('jscript-encode'));
});

test('.wsf sniffed without extension', () => {
  const r = ingestBytes(enc('<job><script language="JScript">WScript.Echo(1);</script></job>'));
  assert.equal(r.scripts.length, 1);
  assert.equal(r.scripts[0]!.code, 'WScript.Echo(1);');
});

test('.hta: inline JS blocks, event handlers, VBScript flagged, src skipped', () => {
  const hta = `<html><head><HTA:APPLICATION ID="x" WINDOWSTATE="minimize"/>
<script language="VBScript">window.resizeTo 0,0</script>
<script type="text/javascript">var a = new ActiveXObject("WScript.Shell");</script>
<script src="https://example.invalid/x.js"></script>
<script>a.Run("cmd /c echo 1", 0);</script>
<script type="text/template"><div>no</div></script>
</head><body onload="javascript:a.Run(&quot;calc&quot;)"></body></html>`;
  const r = ingestBytes(enc(hta), { name: 'x.hta' });
  assert.equal(r.error, undefined);
  const codes = r.scripts.map((s) => s.code);
  assert.deepEqual(codes, ['var a = new ActiveXObject("WScript.Shell");', 'a.Run("cmd /c echo 1", 0);', 'a.Run("calc")']);
  assert.ok(r.scripts.every((s) => s.dialectHint === 'jscript'));
  assert.ok(ids(r).includes('vbscript-block'));
  assert.ok(ids(r).includes('hta-application'));
  assert.ok(ids(r).includes('external-script-src'));
  assert.match(r.scripts[2]!.via, /<body onload>/);
});

test('.html gets browser hint', () => {
  const r = ingestBytes(enc('<!doctype html><html><script>document.write("x")</script></html>'), { name: 'p.html' });
  assert.equal(r.scripts.length, 1);
  assert.equal(r.scripts[0]!.dialectHint, 'browser');
});

test('JSON: JS-valued strings extracted, base64 noise not mistaken for JS, base64+XOR with key', () => {
  const js = ('function f(a){return a*2;} var x = f(21); if (x) { console.log(x); }\n').repeat(5);
  const key = 'y-p_>d$0B&@^1aQk';
  const blob = Buffer.from(xorBytes(enc(js.repeat(4)), key)).toString('base64');
  const noise = Buffer.from(new Uint8Array(600).map((_, i) => (i * 37 + 11) & 0xff)).toString('base64');
  const json = JSON.stringify({ meta: 'x', inz: js, body: blob, noise, nested: { deep: [js] } });
  const r = ingestBytes(enc(json), { name: 'c.json', candidateKeys: ['wrong-key-12345', key] });
  assert.equal(r.error, undefined);
  const vias = r.scripts.map((s) => s.via).sort();
  assert.deepEqual(vias, ['json key=body > base64 > xor key=' + key, 'json key=inz', 'json key=nested.deep[0]'].sort());
  const dec = r.scripts.find((s) => s.kind === 'decrypt')!;
  assert.equal(dec.code, js.repeat(4));
  assert.ok(ids(r).includes('json-encoded-blob'));

  const nokey = ingestBytes(enc(JSON.stringify({ body: blob })), { name: 'c.json' });
  assert.equal(nokey.error, 'json without embedded JS');
});

// ---------------------------------------------------------------- npm

test('lifecycle command parsing', () => {
  assert.deepEqual(parseLifecycle('postinstall', 'node scripts/setup.js').map((r) => r.file), ['scripts/setup.js']);
  assert.deepEqual(parseLifecycle('install', 'node --no-warnings ./x && echo ok').map((r) => r.file), ['./x']);
  const inline = parseLifecycle('preinstall', `node -e "require('child_process').exec(\\"id\\")"`);
  assert.equal(inline[0]!.inline, `require('child_process').exec("id")`);
  assert.equal(parseLifecycle('prepare', 'node --eval=1+1')[0]!.inline, '1+1');
  assert.equal(parseLifecycle('prepare', 'tsc -p .').length, 0);
});

async function makePackage(dir: string): Promise<void> {
  await mkdir(join(dir, 'lib'), { recursive: true });
  await mkdir(join(dir, 'scripts'), { recursive: true });
  await mkdir(join(dir, 'node_modules', 'dep'), { recursive: true });
  await writeFile(
    join(dir, 'package.json'),
    JSON.stringify({
      name: '@evil/pkg',
      version: '1.0.0',
      main: 'lib/index.js',
      bin: { evil: './bin/cli' },
      scripts: { preinstall: `node -e "require('os').homedir()"`, postinstall: 'node scripts/setup', test: 'node test.js' },
    }),
  );
  await writeFile(join(dir, 'lib', 'index.js'), 'module.exports = 1;\n');
  await writeFile(join(dir, 'scripts', 'setup.js'), 'require("child_process").exec("id");\n');
  await mkdir(join(dir, 'bin'));
  await writeFile(join(dir, 'bin', 'cli'), '#!/usr/bin/env node\nrequire("../lib");\n');
  await writeFile(join(dir, 'other.mjs'), 'export default 2;\n');
  await writeFile(join(dir, 'node_modules', 'dep', 'index.js'), 'exports.a = 1;\n');
  await writeFile(join(dir, 'README.md'), '# hi\n');
}

test('npm package directory', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'jsa-npm-'));
  try {
    await makePackage(dir);
    await symlink('/etc/passwd', join(dir, 'link.js'));
    const r = await ingestPath(dir);
    assert.equal(r.error, undefined);
    assert.match(r.sha256, /^[0-9a-f]{64}$/);
    const byPath = new Map(r.scripts.filter((s) => s.packagePath).map((s) => [s.packagePath!, s]));
    assert.equal(byPath.get('scripts/setup.js')?.entryPoint, 'scripts.postinstall');
    assert.equal(byPath.get('lib/index.js')?.entryPoint, 'main');
    assert.equal(byPath.get('bin/cli')?.entryPoint, 'bin.evil');
    assert.ok(byPath.has('other.mjs'));
    assert.ok(byPath.has('node_modules/dep/index.js'));
    assert.ok(!byPath.has('link.js'), 'symlink must not be followed');
    assert.ok(!byPath.has('README.md'));
    const inline = r.scripts.find((s) => s.entryPoint === 'scripts.preinstall');
    assert.equal(inline?.code, `require('os').homedir()`);
    assert.ok(r.scripts.every((s) => s.dialectHint === 'node' && s.kind === 'container'));
    const lc = r.indicators.filter((i) => i.id === 'npm-lifecycle-script').map((i) => i.detail.split(':')[0]);
    assert.deepEqual(lc.sort(), ['postinstall', 'preinstall']);
    assert.ok(ids(r).includes('npm-symlink-skipped'));
    // entry points come first
    assert.ok(r.scripts.slice(0, 4).every((s) => s.entryPoint));
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

/** Minimal ustar writer for fixtures (one long name via a PAX header). */
function tar(files: [string, string][]): Uint8Array {
  const blocks: Buffer[] = [];
  const header = (name: string, size: number, type: string): Buffer => {
    const h = Buffer.alloc(512);
    h.write(name.slice(0, 100), 0, 'utf8');
    h.write('0000644\0', 100);
    h.write('0000000\0', 108);
    h.write('0000000\0', 116);
    h.write(size.toString(8).padStart(11, '0') + '\0', 124);
    h.write('00000000000\0', 136);
    h.write('        ', 148);
    h.write(type, 156);
    h.write('ustar\0', 257);
    h.write('00', 263);
    let sum = 0;
    for (const b of h) sum += b;
    h.write(sum.toString(8).padStart(6, '0') + '\0 ', 148);
    return h;
  };
  const pad = (b: Buffer): Buffer => Buffer.concat([b, Buffer.alloc((512 - (b.length % 512)) % 512)]);
  for (const [name, content] of files) {
    const data = Buffer.from(content);
    if (name.length > 100) {
      const rec0 = ` path=${name}\n`;
      let len = rec0.length + 2;
      len = `${len}${rec0}`.length;
      const pax = Buffer.from(`${len}${rec0}`);
      blocks.push(header('PaxHeader', pax.length, 'x'), pad(pax));
    }
    blocks.push(header(name, data.length, '0'), pad(data));
  }
  blocks.push(Buffer.alloc(1024));
  return new Uint8Array(Buffer.concat(blocks));
}

test('npm .tgz extracted in memory (PAX long name, path traversal ignored)', () => {
  const longDir = 'package/' + 'd'.repeat(120) + '/x.js';
  const tgz = gzipSync(
    tar([
      ['package/package.json', JSON.stringify({ name: 'p', scripts: { install: 'node install.js' } })],
      ['package/install.js', 'require("https").get("https://x.invalid");'],
      ['package/index.js', 'module.exports = 0;'],
      [longDir, 'var long = 1;'],
      ['package/../../escape.js', 'bad();'],
    ]),
  );
  const r = ingestBytes(new Uint8Array(tgz), { name: 'p-1.0.0.tgz' });
  assert.equal(r.error, undefined);
  const paths = r.scripts.map((s) => s.packagePath).sort();
  assert.deepEqual(paths, ['d'.repeat(120) + '/x.js', 'index.js', 'install.js'].sort());
  assert.equal(r.scripts.find((s) => s.packagePath === 'install.js')?.entryPoint, 'scripts.install');
  assert.equal(r.scripts.find((s) => s.packagePath === 'index.js')?.entryPoint, 'main');
});

test('ingestPath on a plain file uses the basename as name', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'jsa-file-'));
  try {
    const p = join(dir, 'drop.jse');
    await writeFile(p, encodeJScriptEncode('WScript.Echo(1);'));
    const r = await ingestPath(p);
    assert.equal(r.name, 'drop.jse');
    assert.equal(r.scripts[0]!.code, 'WScript.Echo(1);');
    const big = await ingestPath(p, { maxBytes: 4 });
    assert.match(big.error ?? '', /too large/);
    assert.match(big.sha256, /^[0-9a-f]{64}$/);
    const missing = await ingestPath(join(dir, 'nope.js'));
    assert.match(missing.error ?? '', /cannot read/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------- real corpus (skipped when absent)

const CAMPAIGN = '/home/nym/Downloads/fullCampaign';
const STAGE1 = '/mnt/samplestore/b02a81974810532fff8f76903e09b20431857bfaff00f2473421f4a4fb8162b5';
const KEYS = ['ThZG+0jfXE6VAGOJ', 'y-p_>d$0B&@^1aQk', 'q4FZkxX{!h,Sr3=@'];

const XOR_CASES: [string, string, string][] = [
  ['s3/cls.raw', 'q4FZkxX{!h,Sr3=@', 'dc45f264c338c024b67c666cea25ffb247e0e4261cf40af6a4ddd2627ccc722f'],
  ['s3/ls.raw', 'y-p_>d$0B&@^1aQk', '228f3c5924325161c398a6c2b66334397b850b6d9248fd1a6ccd65ba1b567eda'],
  ['s4/boot.raw', 'ThZG+0jfXE6VAGOJ', 'a4a9426cea9670d1acc19f263f874fb486c8650540392a517f2d431f0ce94609'],
  ['s4/cb.raw', 'q4FZkxX{!h,Sr3=@', '42335b1f9392ad306eefa6529987ea61c0763c597eaa0ff449092a438d2971c1'],
];

for (const [rel, key, want] of XOR_CASES) {
  test(`real: ${rel} decrypts with all candidate keys offered`, async (t) => {
    const p = join(CAMPAIGN, rel);
    if (!existsSync(p)) return t.skip(`missing ${p}`);
    const r = await ingestPath(p, { candidateKeys: KEYS });
    assert.equal(r.error, undefined);
    assert.equal(r.scripts.length, 1);
    assert.equal(r.scripts[0]!.kind, 'decrypt');
    assert.equal(r.scripts[0]!.via, `xor key=${key}`);
    assert.equal(sha(r.scripts[0]!.code), want);
    const none = await ingestPath(p);
    assert.equal(none.error, 'not text; no candidate key decrypted it');
  });
}

test('real: s4/clb.raw JSON -> inz script + body (base64 + XOR)', async (t) => {
  const p = join(CAMPAIGN, 's4/clb.raw');
  if (!existsSync(p)) return t.skip(`missing ${p}`);
  const r = await ingestPath(p, { candidateKeys: KEYS });
  assert.equal(r.error, undefined);
  const inz = r.scripts.find((s) => s.via === 'json key=inz');
  assert.ok(inz);
  assert.equal(sha(inz.code), 'a3060a908080dbdebfcb67bba7ab183d95e53f7b294d3c0ea439039ab122b42d'); // = s4/js.raw
  const body = r.scripts.find((s) => s.kind === 'decrypt');
  assert.ok(body);
  assert.equal(sha(body.code), '42335b1f9392ad306eefa6529987ea61c0763c597eaa0ff449092a438d2971c1');
});

test('real: Stage 1 whitespace padding', async (t) => {
  if (!existsSync(STAGE1)) return t.skip(`missing ${STAGE1}`);
  const r = await ingestPath(STAGE1);
  assert.equal(r.sha256, 'b02a81974810532fff8f76903e09b20431857bfaff00f2473421f4a4fb8162b5');
  assert.equal(r.scripts.length, 1);
  assert.equal(r.scripts[0]!.kind, 'input');
  assert.equal(sha(r.scripts[0]!.code), r.sha256, 'code must be unchanged');
  const pad = r.indicators.find((i) => i.id === 'whitespace-padding');
  assert.ok(pad);
  const leading = Number(/leading=(\d+)/.exec(pad.detail)?.[1]);
  assert.ok(leading >= 300, pad.detail);
});

test('real: npm-migrate.raw is plain JS', async (t) => {
  const p = join(CAMPAIGN, 's4/npm-migrate.raw');
  if (!existsSync(p)) return t.skip(`missing ${p}`);
  const r = await ingestPath(p, { candidateKeys: KEYS });
  assert.equal(r.error, undefined);
  assert.equal(r.scripts[0]!.kind, 'input');
  assert.equal(sha(r.scripts[0]!.code), '4ed0c1cb85bc134778eca1e859c8ac84db79da3d9b842ab72f31cefd127b0481');
});
