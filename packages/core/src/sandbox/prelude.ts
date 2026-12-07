// Prelude evaluated INSIDE the unwrap isolate (after SANDBOX_GLOBALS, before the sample). It hooks every dynamic code
// compilation sink and installs inert host stubs. Authoritative state (captures, host calls, halt reason) lives on the
// child's host side, reached through the `__jsa_host` ivm.Reference (applySync, copied args/results).
//
// Protocol of __jsa_host(op, a, b, c):
//   ('capture', kind, args[], body, flavor) -> 'run' | 'stub' | 'record' | 'halt'   (flavor: which Function-like ctor)
//   ('hostcall', api, args[])       -> undefined (host records it and marks halted-host-call)
//   ('halt', stop, detail)          -> undefined (host marks the stop reason if none is set yet)
//
// No Proxies anywhere (an uncopyable completion value aborts the process); every script ends with `void 0`.
//
// Hardening: sample code runs after this prelude and can rewrite Array.prototype / Object.prototype / String.prototype.
// Every builtin used on a gate-relevant path is therefore captured here, argument arrays are built with own-property
// defines (no setters, no species), and isolated-vm options are null-prototype objects (no inherited `reference`, `timeout`...).

export const UNWRAP_PRELUDE = String.raw`
(function () {
  'use strict';
  const G = globalThis;
  const host = G.__jsa_host;
  delete G.__jsa_host;
  const defineProperty = Object.defineProperty;
  const getPrototypeOf = Object.getPrototypeOf;
  const RealFunction = Function;
  const realEval = G.eval;
  const AsyncFunction = getPrototypeOf(async function () {}).constructor;
  const GeneratorFunction = getPrototypeOf(function* () {}).constructor;
  const AsyncGeneratorFunction = getPrototypeOf(async function* () {}).constructor;
  const realToString = RealFunction.prototype.toString;
  const apply = Reflect.apply;
  const StringCtor = String;
  const stringSlice = String.prototype.slice;
  const arraySlice = Array.prototype.slice;
  const applySync = host.applySync;
  const MAX_ARG = 4096;
  // Own data property on a fresh array: immune to Array.prototype setters and to species.
  const own = (a, i, v) => { defineProperty(a, i, { __proto__: null, value: v, writable: true, enumerable: true, configurable: true }); };
  // isolated-vm transfer options as null-prototype objects: Object.prototype pollution cannot reach them.
  const CALL_OPTS = { __proto__: null, arguments: { __proto__: null, copy: true }, result: { __proto__: null, copy: true } };

  let halted = false;
  const call = (op, a, b, c, d) => apply(applySync, host, [undefined, [op, a, b, c, d], CALL_OPTS]);

  function haltError() {
    const e = new Error('jsa sandbox: execution halted (stop-after-capture)');
    e.name = 'JsaHalt';
    return e;
  }
  function halt(stop, detail) {
    if (!halted) { halted = true; call('halt', stop, detail); }
    throw haltError();
  }
  function checkHalted() { if (halted) throw haltError(); }

  function str(v) {
    let s;
    try { s = typeof v === 'string' ? v : StringCtor(v); } catch (e) { s = '[unstringifiable ' + typeof v + ']'; }
    return s.length > MAX_ARG ? apply(stringSlice, s, [0, MAX_ARG]) + '...[' + s.length + ' chars]' : s;
  }
  function bodyStr(v) {
    try { return StringCtor(v); } catch (e) { halt('error', 'could not stringify dynamic code body'); }
  }

  // Hooked functions report native-looking source.
  const nativeNames = new WeakMap();
  function native(fn, name) { nativeNames.set(fn, name); defineProperty(fn, 'name', { __proto__: null, value: name }); return fn; }
  const hookedToString = native(function toString() {
    const n = nativeNames.get(this);
    if (n !== undefined) return 'function ' + n + '() { [native code] }';
    return apply(realToString, this, arguments);
  }, 'toString');
  defineProperty(RealFunction.prototype, 'toString', { value: hookedToString, writable: true, configurable: true, enumerable: false });

  // ---------------------------------------------------------------- Function-like constructors
  function makeCtorHook(Real, name) {
    const hooked = native(function () {
      checkHalted();
      const n = arguments.length;
      const params = [];
      for (let i = 0; i < n - 1; i++) own(params, i, bodyStr(arguments[i]));
      const body = n > 0 ? bodyStr(arguments[n - 1]) : '';
      const action = call('capture', 'unwrap-function', params, body, name);
      if (action === 'run') {
        // Compile exactly the strings the gate saw: build the argument list from own properties (no concat / species lookups).
        const all = [];
        for (let i = 0; i < params.length; i++) own(all, i, params[i]);
        own(all, params.length, body);
        return apply(Real, undefined, all);
      }
      if (action === 'halt') halt('halted-after-capture', 'maxCaptures');
      // Impure body: never compiled. The returned stub halts when invoked.
      const stub = native(function () { halt('halted-after-capture', 'invoked impure ' + name + ' body'); }, 'anonymous');
      return stub;
    }, name);
    hooked.prototype = Real.prototype;
    defineProperty(Real.prototype, 'constructor', { value: hooked, writable: true, configurable: true, enumerable: false });
    return hooked;
  }
  const HookedFunction = makeCtorHook(RealFunction, 'Function');
  makeCtorHook(AsyncFunction, 'AsyncFunction');
  makeCtorHook(GeneratorFunction, 'GeneratorFunction');
  makeCtorHook(AsyncGeneratorFunction, 'AsyncGeneratorFunction');
  defineProperty(G, 'Function', { value: HookedFunction, writable: true, configurable: true, enumerable: false });

  // ---------------------------------------------------------------- eval (direct eval(x) calls reach this as well)
  const hookedEval = native(function (x) {
    checkHalted();
    if (typeof x !== 'string') return x;
    const action = call('capture', 'unwrap-eval', [], x);
    if (action === 'run') return realEval(x);
    halt('halted-after-capture', action === 'halt' ? 'maxCaptures' : 'impure eval body');
  }, 'eval');
  defineProperty(G, 'eval', { value: hookedEval, writable: true, configurable: true, enumerable: false });

  // ---------------------------------------------------------------- timers (queued; drained after the main script)
  const timers = [];
  let timerSeq = 0, clock = 0;
  function addTimer(fn, delay, args, repeat) {
    checkHalted();
    const id = ++timerSeq;
    const d = Math.max(0, Number(delay) || 0);
    let run;
    if (typeof fn === 'function') {
      run = () => apply(fn, G, args);
    } else {
      const code = bodyStr(fn);
      const action = call('capture', 'unwrap-timer', [], code);
      if (action === 'halt') halt('halted-after-capture', 'maxCaptures');
      run = action === 'run' ? () => realEval(code) : () => halt('halted-after-capture', 'timer fired with impure body');
      repeat = false;
    }
    timers[timers.length] = { id, at: clock + d, seq: id, d, run, repeat, left: 100 };
    return id;
  }
  function clearTimer(id) { for (let i = 0; i < timers.length; i++) if (timers[i].id === id) { timers.splice(i, 1); return; } }
  const tail = (a) => apply(arraySlice, a, [2]);
  const defG = (name, fn) => defineProperty(G, name, { value: native(fn, name), writable: true, configurable: true, enumerable: false });
  defG('setTimeout', function (fn, delay) { return addTimer(fn, delay, tail(arguments), false); });
  defG('setInterval', function (fn, delay) { return addTimer(fn, delay, tail(arguments), true); });
  defG('setImmediate', function (fn) { return addTimer(fn, 0, apply(arraySlice, arguments, [1]), false); });
  defG('clearTimeout', function (id) { clearTimer(id); });
  defG('clearInterval', function (id) { clearTimer(id); });
  defG('clearImmediate', function (id) { clearTimer(id); });

  function drain() {
    let runs = 0;
    while (timers.length > 0 && runs < 10000) {
      checkHalted();
      let k = 0;
      for (let i = 1; i < timers.length; i++) {
        const a = timers[i], b = timers[k];
        if (a.at < b.at || (a.at === b.at && a.seq < b.seq)) k = i;
      }
      const t = timers[k];
      clock = t.at;
      if (t.repeat && --t.left > 0) { t.at = clock + Math.max(1, t.d); t.seq = ++timerSeq; } else timers.splice(k, 1);
      runs++;
      try { t.run(); } catch (e) { if (halted) throw e; }
    }
  }

  // ---------------------------------------------------------------- document.write (recorded, not interpreted; execution continues)
  function write(sep) {
    return function () {
      checkHalted();
      let s = '';
      for (let i = 0; i < arguments.length; i++) s += bodyStr(arguments[i]);
      const action = call('capture', 'unwrap-write', [], s + sep);
      if (action === 'halt') halt('halted-after-capture', 'maxCaptures');
    };
  }
  const document = { write: native(write(''), 'write'), writeln: native(write('\n'), 'writeln') };
  defineProperty(G, 'document', { value: document, writable: true, configurable: true, enumerable: false });

  // ---------------------------------------------------------------- host stubs: access is fine, call/construct halts
  function hostStub(api, name) {
    return native(function () {
      checkHalted();
      const a = [];
      for (let i = 0; i < arguments.length; i++) own(a, i, str(arguments[i]));
      halted = true;
      call('hostcall', api, a);
      throw haltError();
    }, name);
  }
  function stubObject(prefix, methods, props) {
    const o = props || {};
    for (const m of methods) o[m] = hostStub(prefix + '.' + m, m);
    return o;
  }
  const defV = (name, value) => defineProperty(G, name, { value, writable: true, configurable: true, enumerable: false });

  defV('global', G);
  const require = hostStub('require', 'require');
  require.resolve = hostStub('require.resolve', 'resolve');
  require.cache = {};
  const module = { id: '.', filename: 'C:\\Users\\user\\AppData\\Local\\Temp\\sample.js', loaded: false, children: [], paths: [], exports: {} };
  module.require = hostStub('module.require', 'require');
  require.main = module;
  defV('require', require);
  defV('module', module);
  defV('exports', module.exports);
  defV('__filename', module.filename);
  defV('__dirname', 'C:\\Users\\user\\AppData\\Local\\Temp');

  defV('process', stubObject('process', ['exit', 'abort', 'on', 'once', 'off', 'addListener', 'removeListener', 'emit',
    'cwd', 'chdir', 'kill', 'nextTick', 'binding', '_linkedBinding', 'dlopen', 'hrtime', 'memoryUsage', 'cpuUsage',
    'uptime', 'umask', 'emitWarning', 'getuid', 'getgid', 'geteuid', 'getegid', 'setuid', 'setgid', 'send', 'disconnect'], {
    env: {}, argv: ['C:\\Program Files\\nodejs\\node.exe', 'C:\\Users\\user\\AppData\\Local\\Temp\\sample.js'], execArgv: [],
    platform: 'win32', arch: 'x64', pid: 4242, ppid: 4240, title: 'node', version: 'v22.0.0',
    versions: { node: '22.0.0', v8: '12.4.254' }, execPath: 'C:\\Program Files\\nodejs\\node.exe', exitCode: undefined,
    release: { name: 'node' }, config: {}, features: {},
  }));
  G.process.hrtime.bigint = hostStub('process.hrtime.bigint', 'bigint');

  const WScript = stubObject('WScript', ['CreateObject', 'GetObject', 'ConnectObject', 'DisconnectObject', 'Echo', 'Sleep', 'Quit'], {
    Name: 'Windows Script Host', Version: '5.812', BuildVersion: 0,
    FullName: 'C:\\Windows\\System32\\wscript.exe', Path: 'C:\\Windows\\System32',
    ScriptFullName: 'C:\\Users\\user\\AppData\\Local\\Temp\\sample.js', ScriptName: 'sample.js', Interactive: true, Timeout: 0,
  });
  WScript.Arguments = hostStub('WScript.Arguments', 'Arguments');
  WScript.Arguments.Count = hostStub('WScript.Arguments.Count', 'Count');
  WScript.StdOut = stubObject('WScript.StdOut', ['Write', 'WriteLine']);
  WScript.StdErr = stubObject('WScript.StdErr', ['Write', 'WriteLine']);
  WScript.StdIn = stubObject('WScript.StdIn', ['Read', 'ReadLine', 'ReadAll']);
  defV('WScript', WScript);
  defV('WSH', WScript);
  defV('ActiveXObject', hostStub('ActiveXObject', 'ActiveXObject'));
  defV('GetObject', hostStub('GetObject', 'GetObject'));
  defV('fetch', hostStub('fetch', 'fetch'));
  defV('XMLHttpRequest', hostStub('XMLHttpRequest', 'XMLHttpRequest'));
  const Buffer = hostStub('Buffer', 'Buffer');
  for (const m of ['from', 'alloc', 'allocUnsafe', 'allocUnsafeSlow', 'concat', 'isBuffer', 'byteLength', 'compare', 'isEncoding']) {
    Buffer[m] = hostStub('Buffer.' + m, m);
  }
  defV('Buffer', Buffer);
  const noop = () => undefined;
  defV('console', { log: noop, info: noop, warn: noop, error: noop, debug: noop, trace: noop, dir: noop });

  // ---------------------------------------------------------------- entry points (grabbed as References and deleted by the host)
  defV('__jsa_run', function (code) { checkHalted(); realEval(code); });
  defV('__jsa_drain', function () { drain(); });
})();
void 0;
`;
