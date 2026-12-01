import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createSandboxEval } from '../../src/sandbox/index.ts';

test('safe globals: atob / btoa', async () => {
  const ev = createSandboxEval();
  assert.equal(await ev('atob("aGVsbG8gd29ybGQ=")'), 'hello world');
  assert.equal(await ev('btoa("hello world")'), 'aGVsbG8gd29ybGQ=');
  assert.equal(await ev('atob(btoa("\\u00ff\\u0000ab"))'), 'ÿ\u0000ab');
  await assert.rejects(ev('atob("@@@")'), /not correctly encoded/);
  await assert.rejects(ev('btoa("\\u0100")'), /Latin1/);
});

test('safe globals: TextDecoder labels and inputs', async () => {
  const ev = createSandboxEval();
  // Stage 1 shape: default label, Uint8Array input.
  assert.equal(await ev('new TextDecoder().decode(new Uint8Array([104,195,169,240,159,152,128]))'), 'hé\u{1F600}');
  assert.equal(await ev('new TextDecoder("UTF8").decode(new Uint8Array([0xef,0xbb,0xbf,65]).buffer)'), 'A');
  assert.equal(await ev('new TextDecoder("utf-8").decode([104, 105])'), 'hi');
  assert.equal(await ev('new TextDecoder().decode(new Uint8Array([0,104,105,0]).subarray(1,3))'), 'hi');
  assert.equal(await ev('new TextDecoder().decode(new Uint16Array([0x6968]))'), 'hi');
  assert.equal(await ev('new TextDecoder().decode()'), '');
  assert.equal(await ev('new TextDecoder().decode(new Uint8Array([0xff, 65]))'), '�A');
  await assert.rejects(ev('new TextDecoder("utf-8", {fatal:true}).decode(new Uint8Array([0xff]))'), /not valid/);
  assert.equal(await ev('new TextDecoder("utf-16le").decode(new Uint8Array([104,0,105,0]))'), 'hi');
  assert.equal(await ev('new TextDecoder("utf-16").decode(new Uint8Array([0xff,0xfe,104,0,0x3d,0xd8,0x00,0xde]))'), 'h\u{1F600}');
  assert.equal(await ev('new TextDecoder("latin1").decode(new Uint8Array([0x63,0x61,0x66,0xe9]))'), 'café');
  assert.equal(await ev('new TextDecoder("iso-8859-1").decode(new Uint8Array([0x80,0xff]))'), '\u0080ÿ');
  assert.equal(await ev('new TextDecoder("windows-1252").encoding'), 'windows-1252');
  assert.equal(await ev('new TextDecoder("utf-16le").encoding'), 'utf-16le');
  assert.equal(await ev('new TextDecoder().encoding'), 'utf-8');
  await assert.rejects(ev('new TextDecoder("koi8-r")'), /RangeError|not supported/);
  assert.equal(await ev('try { new TextDecoder("shift_jis"); "no" } catch (e) { e instanceof RangeError ? "RangeError" : "other" }'), 'RangeError');
});

test('safe globals: TextEncoder', async () => {
  const ev = createSandboxEval();
  assert.deepEqual(await ev('Array.from(new TextEncoder().encode("h\\u00e9\\u{1F600}"))'), [104, 195, 169, 240, 159, 152, 128]);
  assert.equal(await ev('new TextDecoder().decode(new TextEncoder().encode("round \\u20ac trip"))'), 'round € trip');
});

test('createSandboxEval: webcrack-shaped call returns copied array', async () => {
  const ev = createSandboxEval();
  const code = `(() => {
    var arr = ['aGVsbG8=', 'd29ybGQ='];
    function dec(i) { return atob(arr[i]); }
    return [dec(0), dec(1)]
  })()`;
  assert.deepEqual(await ev(code), ['hello', 'world']);
  // statements followed by an expression: completion value is the result
  assert.equal(await ev('var x = 20; x + 22'), 42);
});

test('createSandboxEval: globals do not leak between calls', async () => {
  const ev = createSandboxEval();
  await ev('var leaked = 1; globalThis.alsoLeaked = 2;');
  assert.equal(await ev('typeof leaked + "," + typeof alsoLeaked'), 'undefined,undefined');
  assert.equal(await ev('typeof require + typeof process + typeof __jsa_eval'), 'undefinedundefinedundefined');
});

test('createSandboxEval: timeout rejects and evaluator keeps working', async () => {
  const ev = createSandboxEval({ timeoutMs: 300 });
  await assert.rejects(ev('while (true) {}'), /timed out/);
  assert.equal(await ev('1 + 1'), 2);
});

test('createSandboxEval: OOM rejects, isolate is recreated', async () => {
  const ev = createSandboxEval({ timeoutMs: 10000, memoryLimitMb: 8 });
  await assert.rejects(ev('const a = []; while (true) a.push(new Array(1e5).fill("xxxxxxxx" + a.length));'));
  assert.equal(await ev('"alive"'), 'alive');
});

test('createSandboxEval: uncopyable results become errors, process survives', async () => {
  const ev = createSandboxEval();
  await assert.rejects(ev('(function () {})'), /uncopyable result: function/);
  await assert.rejects(ev('var o = {}; o.self = o; o'), /cycle/);
  await assert.rejects(ev('new Proxy({}, { ownKeys() { throw new Error("trap") } })'), /trap/);
  // A transparent Proxy is copied as a plain value instead of aborting the process.
  assert.deepEqual(await ev('new Proxy(["a", "b"], {})'), ['a', 'b']);
  assert.deepEqual(await ev('new Proxy({ k: 1 }, {})'), { k: 1 });
  assert.deepEqual(await ev('new Uint8Array([1, 2])'), [1, 2]);
  assert.equal(await ev('"still alive"'), 'still alive');
});
