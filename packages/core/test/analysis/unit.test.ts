import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { classifyString, isBtcLegacy, scanText, type Found } from '../../src/analysis/iocs.ts';
import { LineIndex } from '../../src/analysis/lines.ts';
import { extractStrings, unescapeJs } from '../../src/analysis/rawscan.ts';
import { loadRules, validateRule } from '../../src/analysis/rules.ts';
import { analyze, iocValues, repoRules, ruleIds } from './helpers.ts';

const lit = (s: string, network = false): Found[] => {
  const out: Found[] = [];
  classifyString(s, { kind: 'literal', network }, out);
  return out;
};
const types = (f: Found[], type: string) => f.filter((x) => x.type === type).map((x) => x.value);

test('LineIndex maps UTF-16 offsets to 1-based line/column', () => {
  const code = 'a\nbc\r\nd\re\u2028f😀g';
  const li = new LineIndex(code);
  assert.deepEqual(li.pos(0), { line: 1, column: 1, offset: 0 });
  assert.deepEqual(li.pos(2), { line: 2, column: 1, offset: 2 });
  assert.deepEqual(li.pos(3), { line: 2, column: 2, offset: 3 });
  assert.equal(li.pos(6).line, 3);
  assert.equal(li.pos(8).line, 4);
  assert.equal(li.pos(10).line, 5);
  assert.deepEqual(li.pos(13), { line: 5, column: 4, offset: 13 }); // after the surrogate pair
  assert.equal(li.pos(9999).offset, code.length);
});

test('rules: repo rules load; every rule has a dialect-consistent id prefix', () => {
  const rules = repoRules();
  assert.ok(rules.length >= 35, `rule count ${rules.length}`);
  for (const r of rules) {
    assert.match(r.id, /^(wsh|node|common)-/);
    if (r.id.startsWith('wsh-')) assert.ok(r.dialects?.includes('jscript'), r.id);
  }
});

test('rules: validation errors name the file and the reason', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'jsa-rules-'));
  const base = 'id: x-test\ntitle: t\ncategory: execution\nseverity: low\nselector: CallExpression\n';
  const cases: [string, RegExp][] = [
    [base + 'bogus: 1\n', /unknown key 'bogus'/],
    [base.replace('selector: CallExpression', 'selector: "CallExpression[["'), /bad selector/],
    [base + 'capture: { a: arguments.0 }\nwhere: { a: "/(/" }\n', /bad regex in 'where.a'/],
    [base + 'where: { b: "x" }\n', /unknown capture/],
    [base.replace('execution', 'pwnage'), /'category' must be one of/],
    [base.replace('selector: CallExpression', 'selector: "!CallExpression > Literal"'), /subject marker/],
  ];
  for (const [yml, re] of cases) {
    const f = path.join(dir, 'r.yml');
    fs.writeFileSync(f, yml);
    assert.throws(() => loadRules([dir]), (e: Error) => re.test(e.message) && e.message.includes(f), yml);
  }
  fs.writeFileSync(path.join(dir, 'r.yml'), `- ${base.replace(/\n(?=.)/g, '\n  ')}- ${base.replace(/\n(?=.)/g, '\n  ')}`);
  assert.throws(() => loadRules([dir]), /duplicate id/);
  fs.rmSync(dir, { recursive: true });
  assert.throws(() => validateRule({ id: 'Bad Id', title: 't', category: 'execution', severity: 'low', selector: 'X' }), /'id' must match/);
});

test('rules: captures fold constants, resolve identifiers, see bracket access; where/unless filter', () => {
  const rule = validateRule({
    id: 't-progid',
    title: 't',
    category: 'execution',
    severity: 'low',
    selector: 'NewExpression[callee.name="ActiveXObject"]',
    capture: { progid: 'arguments.0' },
    where: { progid: '/^wscript\\.shell$/i' },
  });
  const run = validateRule({ id: 't-run', title: 't', category: 'execution', severity: 'low', selector: 'CallExpression[callee.property.name="Run"]', capture: { cmd: 'arguments.0' }, unless: { cmd: '/^calc$/' } });
  const a = analyze('var p = "Scripting." + "FileSystemObject";\nvar s = new ActiveXObject("Wscr" + "ipt" + ".Shell");\nnew ActiveXObject(p);\ns["Run"]("cmd /c " + x);\ns.Run("calc");', 'jscript', [rule, run]);
  assert.deepEqual(
    a.hits.map((h) => [h.rule, h.pos.line, h.values]),
    [
      ['t-progid', 2, { progid: 'Wscript.Shell' }],
      ['t-run', 4, { cmd: 'cmd /c ${…}' }],
    ],
  );
});

test('rules: dialect filter', () => {
  const code = 'new ActiveXObject("WScript.Shell"); require("child_process");';
  assert.ok(ruleIds(analyze(code, 'jscript')).has('wsh-progid-shell'));
  assert.ok(!ruleIds(analyze(code, 'jscript')).has('node-child-process'));
  assert.ok(!ruleIds(analyze(code, 'node')).has('wsh-progid-shell'));
  const u = ruleIds(analyze(code, 'unknown'));
  assert.ok(u.has('wsh-progid-shell') && u.has('node-child-process'));
});

test('parse: one syntax error does not lose the rest of the file (line blanking)', () => {
  const a = analyze('var a = ;\nvar b = new ActiveXObject("ADODB.Stream");\n', 'jscript');
  assert.equal(a.parse.ok, false);
  assert.equal(a.parse.fallback, true);
  assert.deepEqual(a.parse.errors[0]?.pos, { line: 1, column: 9, offset: 8 });
  assert.deepEqual(a.parse.blankedLines, [1]);
  assert.ok(ruleIds(a).has('wsh-progid-adodb-stream'));
});

test('parse: statement-level repair on a single line (spike case)', () => {
  const a = analyze('var a = ; var b = new ActiveXObject("ADODB.Stream");', 'jscript');
  assert.equal(a.parse.fallback, true);
  assert.deepEqual(a.parse.blankedLines, [1]);
  assert.ok(ruleIds(a).has('wsh-progid-adodb-stream'));
});

test('parse: unrecoverable damage falls back to the raw-text scan (IOCs never lost)', () => {
  const code = 'function f( { var u = "http://evil.example.com/x"; new ActiveXObject("ADODB." + "Stream") }';
  const a = analyze(code, 'jscript');
  assert.equal(a.parse.fallback, true);
  assert.equal(a.parse.coverage, 0);
  assert.deepEqual(iocValues(a, 'url'), ['http://evil.example.com/x']);
  assert.deepEqual(iocValues(a, 'progid'), ['ADODB.Stream']); // joined from "ADODB." + "Stream" in raw text
  assert.ok(a.iocs.every((i) => i.source === 'raw-text'));
  assert.equal(a.iocs.find((i) => i.type === 'url')?.pos?.offset, code.indexOf('http://'));
});

test('parse: hostile nesting is not handed to the native parser (it would crash the process)', () => {
  const chain = 'var u = ' + Array.from({ length: 30000 }, () => '"A"').join(' + ') + '; var z = "http://after.example.com/";';
  const deep = 'var u = ' + '('.repeat(20000) + '1' + ')'.repeat(20000) + '; var z = "http://after.example.com/";';
  for (const code of [chain, deep]) {
    const a = analyze(code);
    assert.match(a.parse.errors[0]?.message ?? '', /nests too deeply/);
    assert.deepEqual(iocValues(a, 'url'), ['http://after.example.com/']);
  }
  // long-but-safe chains are walked iteratively and folded
  const s = 'http://split.example.com/p' + 'A'.repeat(4000);
  const ok = analyze('var u = ' + [...s].map((c) => JSON.stringify(c)).join(' + ') + ';');
  assert.equal(ok.parse.ok, true);
  assert.deepEqual(iocValues(ok, 'domain'), ['split.example.com']);
});

test('parse: module and commonjs syntax are retried', () => {
  assert.equal(analyze('import fs from "fs"; fs.readFileSync("/etc/passwd");').parse.sourceType, 'module');
  const c = analyze('const cp = require("child_process");\nif (!x) return;\ncp.execSync("whoami");', 'node');
  assert.equal(c.parse.sourceType, 'commonjs');
  assert.equal(c.parse.ok, true);
  assert.ok(ruleIds(c).has('node-exec'));
});

test('iocs: version strings and dotted code are not ipv4/domains', () => {
  const ua = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
  assert.deepEqual(types(lit(ua), 'ipv4'), []);
  assert.deepEqual(types(lit(ua), 'user-agent'), [ua]);
  for (const s of ['v1.2.3.4', 'version 10.0.0.1', '1.2.3.4.5', 'module.exports', 'a.length', 'index.js', 'get-pip.py', 'README.md', 'this.id', 'fs.readFileSync', 'window.location.href']) {
    const f = lit(s);
    assert.deepEqual(types(f, 'ipv4'), [], s);
    assert.deepEqual(types(f, 'domain'), [], s);
  }
  assert.deepEqual(types(lit('connect to 8.8.8.8 now'), 'ipv4'), ['8.8.8.8']);
  assert.deepEqual(types(lit('eth.drpc.org'), 'domain'), ['eth.drpc.org']);
  assert.deepEqual(types(lit('1rpc.io'), 'domain'), ['1rpc.io']);
  assert.deepEqual(types(lit('https://bootstrap.pypa.io/get-pip.py'), 'domain'), ['bootstrap.pypa.io']);
});

test('iocs: crypto addresses with boundaries and checksums', () => {
  const addr = '0x1eef0849eda15d87f64e51c73c8442cf3c8bcef3';
  assert.deepEqual(types(lit(addr), 'eth-address'), [addr]);
  assert.deepEqual(types(lit('0x' + 'ab'.repeat(32)), 'eth-address'), []); // a 32-byte hash is not an address
  assert.ok(isBtcLegacy('1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa'));
  assert.ok(!isBtcLegacy('1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb'));
  assert.deepEqual(types(lit('bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq'), 'btc-address'), ['bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq']);
});

test('iocs: paths, registry, commands, env vars, blobs', () => {
  assert.deepEqual(types(lit('HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\x'), 'registry-key'), ['HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\x']);
  assert.deepEqual(types(lit('C:\\Users\\Public\\a.exe'), 'file-path'), ['C:\\Users\\Public\\a.exe']);
  assert.deepEqual(types(lit('%APPDATA%\\x\\y.js'), 'file-path'), ['%APPDATA%\\x\\y.js']);
  assert.deepEqual(types(lit('%APPDATA%'), 'file-path'), []);
  assert.deepEqual(types(lit('%APPDATA%'), 'env-var'), ['%APPDATA%']);
  assert.deepEqual(types(lit('%e4pbQ%'), 'env-var'), []); // obfuscator noise
  assert.deepEqual(types(lit('/tmp/get-pip.py'), 'file-path'), ['/tmp/get-pip.py']);
  assert.deepEqual(types(lit('Startup'), 'file-path'), []);
  assert.equal(types(lit('powershell -nop -enc AAAA'), 'command-line').length, 1);
  assert.equal(types(lit('node -e "x"'), 'command-line').length, 1);
  assert.deepEqual(types(lit('the node is here'), 'command-line'), []);
  const b64 = Buffer.from('x'.repeat(30) + 'Hello World 123 with mixed content!!').toString('base64');
  assert.equal(types(lit(b64), 'base64-blob').length, 1);
  assert.equal(types(lit('deadbeef'.repeat(8) + '0123'), 'hex-blob').length, 1);
});

test('iocs: url paths need a network context or a :port prefix', () => {
  assert.deepEqual(types(lit('/0x/cls'), 'url-path'), []);
  assert.deepEqual(types(lit('/0x/cls', true), 'url-path'), ['/0x/cls']);
  assert.deepEqual(types(lit(':443/0x/ls'), 'url-path'), ['/0x/ls']);
  const a = analyze('const s = p._H2; get(s + "/d/7zr.exe"); const u = new URL(base + "/$/boot"); x = "http://" + ip + ":443/0x/cls"; fs.readFileSync(dir + "/a/b.txt");');
  assert.deepEqual(iocValues(a, 'url-path').sort(), ['/$/boot', '/0x/cls', '/d/7zr.exe']);
});

test('iocs: comments are scanned; dedupe counts occurrences', () => {
  const a = analyze('// c2: http://198.51.100.9/x\nvar a = "http://198.51.100.9/x"; var b = "http://198.51.100.9/x";');
  const u = a.iocs.find((i) => i.type === 'url')!;
  assert.equal(u.source, 'comment');
  assert.equal(u.count, 3);
  assert.deepEqual(u.pos, { line: 1, column: 8, offset: 7 });
});

test('rawscan: string extraction and escape decoding without evaluation', () => {
  assert.equal(unescapeJs('a\\x41\\u0042\\u{43}\\n\\\\'), 'aABC\n\\');
  const s = extractStrings('var a = "x\\"y"; b = \'q\'; c = `t${1}`;');
  assert.deepEqual(
    s.map((x) => x.value),
    ['x"y', 'q', 't${1}'],
  );
  const out: Found[] = [];
  scanText('see https://example.com/a and 0x1eef0849eda15d87f64e51c73c8442cf3c8bcef3', out);
  assert.ok(out.some((f) => f.type === 'url') && out.some((f) => f.type === 'eth-address'));
});

test('keyCandidates: XOR keys through declarators, parameters and call sites; crypto keys', () => {
  const code = `
    function getCode(key, url) {
      function dec(buf) { var kn = key.length; for (var i = 0; i < buf.length; i++) buf[i] ^= key.charCodeAt(i % kn); return buf; }
      return dec(fetchIt(url));
    }
    function run(url, key) { return getCode(key, url); }
    run("http://x", "q4FZkxX{!h,Sr3=@");
    (function (b) { let c = "ThZG+0jfXE6VAGOJ"; let f = ""; for (let g = 0; g < b.length; g++) { let i = b.charCodeAt(g); let j = c.charCodeAt(g % c.length); f += String.fromCharCode(i ^ j); } return f; })(data);
    crypto.createDecipheriv("aes-128-cbc", Buffer.from("00112233445566778899aabbccddeeff", "hex"), iv);
    var h = (a ^ 0x9e3779b9) >>> 0;`;
  const a = analyze(code, 'node');
  assert.deepEqual(a.keyCandidates.sort(), ['00112233445566778899aabbccddeeff', 'ThZG+0jfXE6VAGOJ', 'q4FZkxX{!h,Sr3=@'].sort());
});
