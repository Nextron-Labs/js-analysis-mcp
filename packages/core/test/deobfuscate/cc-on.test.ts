import assert from 'node:assert/strict';
import { test } from 'node:test';
import { parseSync } from 'oxc-parser';
import { exposeCcOn } from '../../src/deobfuscate/cc-on.ts';

const parses = (code: string) => {
  const r = parseSync('t.js', code, { sourceType: 'script' });
  return r.errors.length === 0 && r.program.body.length > 0;
};

test('exposes code hidden in /*@cc_on ... @*/', () => {
  const r = exposeCcOn('/*@cc_on @if (@_jscript_version >= 5) var s = new ActiveXObject("WScript.Shell"); @end @*/ var x = 1;');
  assert.ok(r.changed);
  assert.match(r.code, /if \(__cc__jscript_version >= 5\) \{ var s = new ActiveXObject\("WScript.Shell"\);/);
  assert.ok(parses(r.code));
});

test('@set/@if/@elif/@else/@end become a valid if chain', () => {
  const r = exposeCcOn('/*@cc_on\n@set @v = 3\n@if (@_win32 && (@v > 2))\n a();\n@elif (@_mac)\n b();\n@else\n c();\n@end\n@*/');
  assert.ok(parses(r.code));
  assert.match(r.code, /var __cc_v = 3;/);
  assert.match(r.code, /\} else if \(__cc__mac\) \{/);
});

test('line form and lookalikes inside strings', () => {
  const r = exposeCcOn('//@cc_on var hidden = GetObject("winmgmts:");\nvar y = "/*@ not a comment @*/";');
  assert.match(r.code, /var hidden = GetObject\("winmgmts:"\);/);
  assert.match(r.code, /"\/\*@ not a comment @\*\/"/);
  assert.ok(parses(r.code));
});

test('no-op without conditional compilation', () => {
  assert.deepEqual(exposeCcOn('var a = 1; /* @param x */'), { code: 'var a = 1; /* @param x */', changed: false, regions: 0 });
});
