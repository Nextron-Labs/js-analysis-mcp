// Unflattening must preserve behaviour. Our own pure test programs are obfuscated with js-confuser (array model) or
// written in the JS-Confuser generator shape (params model); original and unflattened code are both executed in
// isolated-vm and their results compared. (Executing is fine here: these are test programs, not samples.)
import assert from 'node:assert/strict';
import { after, describe, test } from 'node:test';
import JsConfuser from 'js-confuser';
import { unflattenStateMachines } from '../../src/deobfuscate/unflatten/index.ts';
import { createSandboxEval } from '../../src/sandbox/index.ts';

const sandbox = createSandboxEval({ timeoutMs: 20000 });
after(() => sandbox.dispose());

const run = async (code: string) => sandbox(`${code}\n;globalThis.__out`);

const PROGRAMS: Record<string, string> = {
  loops_and_branches: `
    function classify(n) { var r = []; for (var i = 0; i < n; i++) { if (i % 15 === 0) r.push("fizzbuzz"); else if (i % 3 === 0) r.push("fizz"); else if (i % 5 === 0) r.push("buzz"); else r.push(String(i)); } return r.join(","); }
    function pick(x) { switch (x) { case 1: return "one.example.invalid"; case 2: return "two.example.invalid"; default: return "other"; } }
    function fib(n) { return n < 2 ? n : fib(n - 1) + fib(n - 2); }
    var acc = 0; var k = 0; while (k < 10) { acc += k * k; k++; }
    globalThis.__out = [classify(31), pick(1), pick(2), pick(9), fib(15), acc].join("|");`,
  closures_and_errors: `
    function makeCounter(start) { var c = start; return { inc: function () { c += 1; return c; }, get: function () { return c; } }; }
    function safeDiv(a, b) { try { if (b === 0) throw new Error("div0"); return a / b; } catch (e) { return "err:" + e.message; } finally { log.push("done " + a); } }
    var log = []; var ctr = makeCounter(5); ctr.inc(); ctr.inc();
    var words = "alpha beta gamma delta".split(" ").map(function (w, i) { return w.toUpperCase() + i; });
    globalThis.__out = JSON.stringify({ c: ctr.get(), d1: safeDiv(10, 4), d2: safeDiv(1, 0), log: log, words: words });`,
};

describe('array model (js-confuser 2.x whole-program flattening)', () => {
  for (const [name, src] of Object.entries(PROGRAMS)) {
    for (const [label, opts] of Object.entries({
      cff: { target: 'browser', controlFlowFlattening: true },
      cff_strings: { target: 'browser', controlFlowFlattening: true, stringConcealing: true, renameVariables: true },
    })) {
      test(`${name} / ${label}: same result after unflattening`, { timeout: 120_000 }, async () => {
        const obf = (await JsConfuser.obfuscate(src, opts as never)) as unknown as { code: string };
        const expected = await run(src);
        assert.equal(await run(obf.code), expected, 'obfuscated program behaves like the source');
        const r = await unflattenStateMachines(obf.code, sandbox);
        assert.ok(r.changed, `not unflattened: ${JSON.stringify(r.machines)} ${r.error ?? ''}`);
        assert.ok(r.machines.some((m) => m.model === 'array' && m.unflattened > 0));
        assert.equal(await run(r.code), expected, 'unflattened program behaves like the source');
      });
    }
  }
});

// Hand-written in the shape of JS-Confuser's generator flattening (seen in the RAT layer): state parameters summed,
// `with (scope.x || scope)`, a no-op wrapper around update sequences, hidden case labels behind scope properties,
// fall-through, default in the middle, an if/else transition, a loop, and two different entry states.
const GENERATOR_MACHINE = `
function W() { W = function () {}; }
var out = [];
function run(first) {
  function* g(a, b, c, S = { o: {} }) {
    while (a + b + c !== 100) {
      with (S.cur || S) switch (a + b + c) {
        case 10:
          W([S.o.hid, S.o.x] = [7, 0], S.cur = S.o, out.push("start:" + first), a += 5, b += a - 15);
          break;
        case S.o.hid + 8:
          W(x = x + 1, out.push("loop" + x));
          if (x < 3) { W(a += 0, b += 0); break; } else { W(a += 20, c += b - b); break; }
        case b - -40:
        case 35:
          W(out.push("tail"));
        default:
          W(out.push("merge"), a += 100 - (a + b + c));
          break;
        case 55:
          out.push("second entry");
          return "early:" + (a + b + c);
      }
    }
    return out.join(",");
  }
  return first ? g(5, 2, 3).next().value : g(50, 2, 3).next().value;
}
globalThis.__out = run(true) + " / " + run(false);`;

describe('params model (JS-Confuser generator flattening)', () => {
  test('generator machine with hidden labels, with-scope, loop and two entries', { timeout: 60_000 }, async () => {
    const expected = await run(GENERATOR_MACHINE);
    const r = await unflattenStateMachines(GENERATOR_MACHINE, sandbox);
    assert.ok(r.changed, JSON.stringify(r.machines));
    const m = r.machines.find((x) => x.name === 'g')!;
    assert.equal(m.unflattened, 2, JSON.stringify(m));
    assert.deepEqual(m.failures, []);
    // Both entries are selected by their state arguments; the original loop survives only as the fallback for
    // entry states never seen in the code.
    assert.match(r.code, /if \(a === 5 && b === 2 && c === 3\)/);
    assert.equal(r.code.split('a += 5').length - 1, 1, 'state updates only in the unseen-entry fallback');
    assert.equal(await run(r.code), expected);
  });

  test('state reads in nested functions that shadow the state names are left alone', async () => {
    const code = `function W(){}
function* g(a, b, S = {}) { while (a + b !== 0) { switch (a + b) { case 3: globalThis.__out = (function (a) { return a * 2; })(21) + b; a -= 1; b -= 2; break; } } }
g(1, 2).next();`;
    const expected = await run(code);
    const r = await unflattenStateMachines(code, sandbox);
    assert.ok(r.changed);
    assert.match(r.code, /function \(a\) \{\s*return a \* 2;/);
    assert.equal(await run(r.code), expected);
  });

  test('unsupported shapes are reported, not guessed', async () => {
    const code = `function* g(a, b) { while (a + b !== 0) { switch (a + b) { case 3: a = Math.random(); break; } } }\ng(1, 2).next();`;
    const r = await unflattenStateMachines(code, sandbox);
    assert.equal(r.changed, false);
    assert.match(r.machines[0]!.failures[0]!, /non-constant/);
  });
});

describe('approximations that must not produce wrong code', () => {
  test('a with-scope write to a hidden-label property is not trusted', async () => {
    // `hid = 99` inside `with (S.cur)` writes S.o.hid, which the label `S.o.hid + 8` reads.
    const code = `function W(){}
var log = [];
function* g(a, b, S = { o: {} }) {
  while (a + b !== 0) {
    with (S.cur || S) switch (a + b) {
      case 3: W([S.o.hid] = [7], S.cur = S.o, log.push("A"), a += 2); break;
      case 5: W(hid = 99, log.push("B"), a += 10); break;
      case S.o.hid + 8: W(log.push("C:hid=" + S.o.hid), a = 0, b = 0); break;
      case 107: W(log.push("D"), a = 0, b = 0); break;
      default: W(log.push("E"), a = 0, b = 0); break;
    }
  }
}
g(1, 2).next(); globalThis.__out = log.join(",");`;
    const expected = await run(code);
    const r = await unflattenStateMachines(code, sandbox);
    assert.equal(await run(r.code), expected, r.code);
  });

  test('a closure reading state the machine changes later is refused, not snapshotted', async () => {
    const code = `function W(){}
var fns = [];
function* g(a, b) {
  while (a + b !== 0) {
    switch (a + b) {
      case 3: fns.push(function () { return a * 10 + b; }); a += 4; break;
      case 7: a = 0; b = 0; break;
    }
  }
}
g(1, 2).next(); globalThis.__out = fns.map(function (f) { return f(); }).join(",");`;
    const expected = await run(code);
    const r = await unflattenStateMachines(code, sandbox);
    assert.equal(await run(r.code), expected);
    assert.match(r.machines[0]?.failures[0] ?? '', /closure reads state/);
  });
});

// Argument-fed machine in the exact shape js-confuser 2.x leaves after whole-program unflattening: the state array is
// the first element of the argument array, reached through a forwarder kept in a scope object.
const ARG_FED = `
function sum(a) { var s = 0; for (var i = 0; i < a.length; i++) s += a[i]; return s; }
var SEQ = [5, -3, 7, 2, 9];
function slice(a, b) { return SEQ.slice(a, b); }
function xorS(n, k) { return String.fromCharCode(((n % 26) + 26) % 26 + 97) + k; }
function E(R = { G: {} }, rt, ARG) {
  [R.Q.st, R.Q.v, R.Q.x = {}] = ARG;
  while (sum(R.Q.st) !== 0) {
    switch (sum(R.Q.st)) {
      case 20:
        R.Q.x.out = [xorS(R.Q.st[0] + 100, "-start"), R.Q.v];
        R.Q.st[0] += R.Q.st[1] - 3, R.Q.st[2] += R.Q.st[3] - 9;
        break;
      case R.Q.st[4] - 1:
        if (R.Q.v > 1) { R.Q.x.out.push("big"); R.Q.st[0] -= 8; break; } else { R.Q.x.out.push("small"); R.Q.st[0] -= 8; break; }
      case 0:
      default:
        R.Q.x.out.push("other:" + sum(R.Q.st)); R.Q.st[0] = -sum(R.Q.st) + R.Q.st[0]; break;
    }
  }
  return R.Q.x.out.join(",");
}
function main(R = { G: {} }) {
  R.G.f = function (...A) { return E({ G: R.G, Q: {} }, undefined, A); };
  return [(1, R.G.f)([...slice(0, 2), 4, 4, 10], 5), (1, R.G.f)([...slice(0, 2), 4, 4, 10], 0)].join(" | ");
}
globalThis.__out = main();`;

describe('argument-fed machines', () => {
  test('unflattened per entry, behaviour unchanged', async () => {
    const expected = await run(ARG_FED);
    const r = await unflattenStateMachines(ARG_FED, sandbox);
    const m = r.machines.find((x) => x.name.includes('argument-fed R.Q.st'));
    assert.ok(m && m.unflattened === 1, JSON.stringify(r.machines));
    assert.match(r.code, /var __jsa_entry\d+ = Array\.isArray\(R\.Q\.st\) \? R\.Q\.st\.join\(","\) : null;\s*if \(__jsa_entry\d+ === "5,-3,4,4,10"\)/);
    assert.match(r.code, /"big"/);
    assert.equal(await run(r.code), expected);
  });

  test('an unseen state with the same dispatch value runs the original loop, not a known branch', async () => {
    // [5, -3, 4, 5, 9] also sums to 20 but behaves differently; it is computed at run time, so it is not a known entry.
    const sameSum = ARG_FED.replace('(1, R.G.f)([...slice(0, 2), 4, 4, 10], 0)', '(1, R.G.f)([...slice(0, 2), 4, 5, Number("9")], 0)');
    const expected = await run(sameSum);
    const r = await unflattenStateMachines(sameSum, sandbox);
    assert.ok(r.changed);
    assert.equal(await run(r.code), expected);
  });

  test('an entry state that never appears literally keeps the original loop', async () => {
    // Same initial state, but not literal at the second call site: only the first entry can be unflattened.
    const dynamic = ARG_FED.replace('(1, R.G.f)([...slice(0, 2), 4, 4, 10], 0)', '(1, R.G.f)([...slice(0, 2), 4, 3 + Number("1"), 10], 0)');
    const expected = await run(dynamic);
    const r = await unflattenStateMachines(dynamic, sandbox);
    assert.equal(await run(r.code), expected);
    assert.match(r.code, /\} else \{\s*while \(sum\(R\.Q\.st\) !== 0\)/, 'fallback loop kept');
  });
});
