import { test } from 'node:test';
import assert from 'node:assert/strict';
import { unwrapLayer } from '../../src/sandbox/index.ts';

// All snippets below are synthetic; they only ever run inside the isolate in the child process.

test('unwrap: Function wrapper with impure body is captured, not executed', async () => {
  const r = await unwrapLayer('var f = new Function("m", "return require(m).execSync(\'calc\')"); f("child_process");');
  assert.equal(r.stop, 'halted-after-capture');
  assert.equal(r.captures.length, 1);
  const c = r.captures[0]!;
  assert.equal(c.kind, 'unwrap-function');
  assert.deepEqual(c.args, ['m']);
  assert.equal(c.body, "return require(m).execSync('calc')");
  assert.equal(c.executed, false);
  assert.match(c.reason, /require/);
  assert.deepEqual(r.hostCalls, []); // the body never ran, so require was never called
  assert.ok(r.ms >= 0);
});

test('unwrap: pure decoder runs, builds the next stage, impure stage is captured', async () => {
  const code = `
    var dec = Function("", "var s = ''; for (var i = 0; i < arguments.length; i++) s += String.fromCharCode(arguments[i] ^ 7); return s;");
    var next = dec.apply(null, ${JSON.stringify([...'require("child_process").exec("x")'].map((ch) => ch.charCodeAt(0) ^ 7))});
    Function(next)();
  `;
  const r = await unwrapLayer(code);
  assert.equal(r.stop, 'halted-after-capture');
  assert.equal(r.captures.length, 2);
  assert.equal(r.captures[0]!.executed, true);
  assert.match(r.captures[0]!.reason, /^pure/);
  assert.equal(r.captures[1]!.body, 'require("child_process").exec("x")');
  assert.equal(r.captures[1]!.executed, false);
  assert.deepEqual(r.hostCalls, []);
});

test('unwrap: Function.prototype.constructor and AsyncFunction/GeneratorFunction are hooked', async () => {
  const code = `
    (function(){}).constructor("return WScript")();
  `;
  const r = await unwrapLayer(code);
  assert.equal(r.captures.length, 1);
  assert.equal(r.captures[0]!.body, 'return WScript');
  assert.equal(r.stop, 'halted-after-capture');

  const r2 = await unwrapLayer(`
    var AF = Object.getPrototypeOf(async function(){}).constructor;
    var GF = Object.getPrototypeOf(function*(){}).constructor;
    var AGF = Object.getPrototypeOf(async function*(){}).constructor;
    AF("a", "return a"); GF("yield 1"); AGF("yield fetch('x')");
  `);
  assert.deepEqual(r2.captures.map((c) => [c.body, c.executed]), [['return a', true], ['yield 1', true], ["yield fetch('x')", false]]);
  assert.equal(r2.stop, 'completed');
});

test('unwrap: eval packer is captured and not executed', async () => {
  // Synthetic p,a,c,k,e,d-style packer whose unpacked payload calls a host API.
  const payload = 'var 0=1("2");0.3("4")';
  const dict = ['sh', 'ActiveXObject', 'WScript.Shell', 'Run', 'calc'];
  const code = `eval(function(p,a,c,k,e,d){e=function(c){return c.toString(a)};` +
    `while(c--){if(k[c]){p=p.replace(new RegExp('\\\\b'+e(c)+'\\\\b','g'),k[c])}}return p}` +
    `(${JSON.stringify(payload)},10,${dict.length},${JSON.stringify(dict.join('|'))}.split('|'),0,{}))`;
  const r = await unwrapLayer(code);
  assert.equal(r.stop, 'halted-after-capture');
  assert.equal(r.captures.length, 1);
  assert.equal(r.captures[0]!.kind, 'unwrap-eval');
  assert.equal(r.captures[0]!.body, 'var sh=ActiveXObject("WScript.Shell");sh.Run("calc")');
  assert.equal(r.captures[0]!.executed, false);
  assert.deepEqual(r.hostCalls, []);
});

test('unwrap: pure eval runs; direct eval goes through the hook', async () => {
  const r = await unwrapLayer('var x = eval("[1,2,3].join(\'-\')"); eval("require(x)")');
  assert.equal(r.captures.length, 2);
  assert.equal(r.captures[0]!.executed, true);
  assert.equal(r.captures[1]!.executed, false);
  assert.equal(r.stop, 'halted-after-capture');
});

test('unwrap: setTimeout string body', async () => {
  const r = await unwrapLayer('setTimeout("new ActiveXObject(\'WScript.Shell\').Run(\'calc\')", 100);');
  assert.equal(r.captures.length, 1);
  assert.equal(r.captures[0]!.kind, 'unwrap-timer');
  assert.equal(r.captures[0]!.executed, false);
  assert.equal(r.stop, 'halted-after-capture');
  assert.deepEqual(r.hostCalls, []);

  const r2 = await unwrapLayer('var n = 0; setTimeout(function () { n++; setTimeout("Math.max(1,2)", 5) }, 10);');
  assert.deepEqual(r2.captures.map((c) => [c.kind, c.executed]), [['unwrap-timer', true]]);
  assert.equal(r2.stop, 'completed');
});

test('unwrap: document.write is recorded and execution continues', async () => {
  const r = await unwrapLayer('document.write("<scr" + "ipt>alert(1)</script>"); document.writeln("x");');
  assert.deepEqual(r.captures.map((c) => [c.kind, c.body, c.executed]), [
    ['unwrap-write', '<script>alert(1)</script>', false],
    ['unwrap-write', 'x\n', false],
  ]);
  assert.equal(r.stop, 'completed');
});

test('unwrap: host call halts and later code never runs, even if the error is caught', async () => {
  const code = `
    try { require('child_process').exec('calc'); } catch (e) {}
    require('https');
    Function('return 1')();
  `;
  const r = await unwrapLayer(code);
  assert.equal(r.stop, 'halted-host-call');
  assert.deepEqual(r.hostCalls, [{ api: 'require', args: ['child_process'] }]);
  assert.equal(r.captures.length, 0);
});

test('unwrap: other host stubs record api names', async () => {
  const cases: [string, string][] = [
    ['new ActiveXObject("MSXML2.XMLHTTP")', 'ActiveXObject'],
    ['WScript.CreateObject("WScript.Shell")', 'WScript.CreateObject'],
    ['process.exit(1)', 'process.exit'],
    ['Buffer.from("aGk=", "base64")', 'Buffer.from'],
    ['fetch("http://example.invalid/")', 'fetch'],
    ['GetObject("winmgmts:")', 'GetObject'],
  ];
  for (const [code, api] of cases) {
    const r = await unwrapLayer(code);
    assert.equal(r.stop, 'halted-host-call', code);
    assert.equal(r.hostCalls[0]?.api, api, code);
  }
});

test('unwrap: passing require as a value and probing module is fine', async () => {
  const code = `
    var k = 'r';
    !function (g, r) { g[k] = r }(global, require);
    var t = typeof module + typeof require + typeof process.env + typeof global.r;
    if (t !== 'objectfunctionobjectfunction') throw new Error(t);
  `;
  const r = await unwrapLayer(code);
  assert.equal(r.stop, 'completed', r.error);
  assert.deepEqual(r.hostCalls, []);
});

test('unwrap: infinite loop times out; process stays alive', async () => {
  const r = await unwrapLayer('while (true) {}', { timeoutMs: 800 });
  assert.equal(r.stop, 'timeout');
  // A loop that swallows the halt sentinel still reports the halt, not the timeout.
  const r2 = await unwrapLayer('while (true) { try { require("fs") } catch (e) {} }', { timeoutMs: 800 });
  assert.equal(r2.stop, 'halted-host-call');
  assert.equal(r2.hostCalls.length, 1);
  assert.equal(process.exitCode ?? 0, 0);
});

test('unwrap: maxCaptures is enforced', async () => {
  const r = await unwrapLayer('for (var i = 0; i < 100; i++) Function("return " + i);', { maxCaptures: 5 });
  assert.equal(r.captures.length, 5);
  assert.equal(r.stop, 'halted-after-capture');
  assert.match(r.error ?? '', /maxCaptures/);
});

test('unwrap: syntax error and uncopyable completion value do not crash', async () => {
  const r = await unwrapLayer('var = ;');
  assert.equal(r.stop, 'error');
  assert.ok(r.error);
  // Completion value is a Proxy; the trailing comment would swallow an appended `;void 0`.
  const r2 = await unwrapLayer('new Proxy({}, {}) // trailing comment');
  assert.equal(r2.stop, 'completed', r2.error);
});

test('unwrap: hooks look native and helper globals are hidden', async () => {
  const code = `
    if (!/\\[native code\\]/.test(Function.toString())) throw new Error('Function');
    if (!/\\[native code\\]/.test(Function.prototype.toString.call(eval))) throw new Error('eval');
    if (typeof __jsa_host + typeof __jsa_run + typeof __jsa_drain !== 'undefinedundefinedundefined') throw new Error('leak');
    if (!((function () {}) instanceof Function)) throw new Error('instanceof');
  `;
  const r = await unwrapLayer(code);
  assert.equal(r.stop, 'completed', r.error);
});
