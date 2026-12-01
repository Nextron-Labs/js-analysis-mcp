// One iterative pass over the oxc AST collecting the structural facts the fingerprints need.
// No recursion (deep ASTs), no oxc Visitor (too slow on MB-sized single-line samples).
import type { AstNode } from './parse.ts';

export interface LoopSwitch {
  start: number;
  end: number;
  cases: number;
  viaWith: boolean;
  /** Loop test is a comparison against a numeric literal (`while(f(s)!==K)`). */
  numericSentinel: boolean;
}

export interface Facts {
  nodes: number;
  stringLiterals: number;
  stringChars: number;
  hexEscapedStrings: number;
  highEntropyStrings: number;
  longStrings: number;
  maxStringLength: number;
  numericLiterals: number;
  hexNumericLiterals: number;
  /** Largest array literal made (>= 90%) of string literals. */
  maxStringArray: number;
  stringArrays: number;
  functionNames: Set<string>;
  /** `name = function(){ return x; }` reassignments (obfuscator.io string-array memoisation). */
  selfReturnAssigns: Set<string>;
  rotatorLoops: string[];
  /** callee name -> calls with only numeric literal args (1-2 args; rc4 variant: number + string). */
  literalArgCalls: Map<string, number>;
  generators: number;
  withStatements: number;
  maxSwitchCases: number;
  loopSwitches: LoopSwitch[];
  debuggerStatements: number;
  functionCtorCalls: { start: number; end: number; argCount: number; literalArgs: boolean; bodyLength: number; params: string[]; isNew: boolean }[];
  dynamicFunctionCtor: number;
  evalCalls: number;
  evalPacker: number;
  evalLiteral: number;
  evalDynamic: number;
  fromCharCodeComputed: number;
  fromCharCodeCalls: number;
  maxFromCharCodeArgs: number;
  charCodeAtCalls: number;
  requireLiteral: Set<string>;
  requireDynamic: number;
  /** `alias = fn[expr]` (non-literal key) on an identifier: alias -> { object, key } */
  computedAliases: Map<string, { object: string; start: number; end: number }>;
  constructorLiteralLookups: number;
  /** callee name -> calls whose first argument is '' */
  emptyFirstArgCalls: Map<string, { count: number; sample: string }>;
  /** callee name -> `name(...)(...)` double calls */
  doubleCalls: Map<string, number>;
  integrityRegex: number;
  selfDefendingRegex: number;
  antiDebugStrings: number;
  teaConstant: number;
}

const BUILTIN_CALLEES = new Set(['parseInt', 'parseFloat', 'Number', 'String', 'Boolean', 'isNaN', 'isFinite', 'Array', 'BigInt', 'Symbol', 'setTimeout', 'setInterval', 'require', 'Date']);

const HEX_ESC = /\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}/;

function strEntropy(s: string): number {
  const counts = new Map<number, number>();
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    counts.set(c, (counts.get(c) ?? 0) + 1);
  }
  let h = 0;
  for (const n of counts.values()) {
    const p = n / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

function isNode(v: unknown): v is AstNode {
  return v !== null && typeof v === 'object' && typeof (v as { type?: unknown }).type === 'string';
}

function ident(n: unknown): string | null {
  return isNode(n) && n.type === 'Identifier' ? (n['name'] as string) : null;
}

function isStringLit(n: unknown): n is AstNode & { value: string } {
  return isNode(n) && n.type === 'Literal' && typeof n['value'] === 'string';
}

function isNumLit(n: unknown): boolean {
  if (!isNode(n)) return false;
  if (n.type === 'Literal' && typeof n['value'] === 'number') return true;
  // -0x1 as UnaryExpression
  return n.type === 'UnaryExpression' && n['operator'] === '-' && isNode(n['argument']) && n['argument'].type === 'Literal' && typeof n['argument']['value'] === 'number';
}

function memberName(n: AstNode): string | null {
  // non-computed or literal-computed property name
  const p = n['property'];
  if (!isNode(p)) return null;
  if (!n['computed'] && p.type === 'Identifier') return p['name'] as string;
  if (isStringLit(p)) return p.value;
  return null;
}

function countCases(sw: AstNode): number {
  const cases = sw['cases'];
  return Array.isArray(cases) ? cases.length : 0;
}

/** First SwitchStatement reachable from a loop body through blocks / `with`. */
function loopSwitch(body: unknown): { sw: AstNode; viaWith: boolean } | null {
  let cur: unknown = body;
  let viaWith = false;
  for (let depth = 0; depth < 4 && isNode(cur); depth++) {
    if (cur.type === 'SwitchStatement') return { sw: cur, viaWith };
    if (cur.type === 'WithStatement') {
      viaWith = true;
      cur = cur['body'];
      continue;
    }
    if (cur.type === 'BlockStatement') {
      const b = cur['body'] as unknown[];
      if (!Array.isArray(b) || b.length === 0 || b.length > 3) return null;
      cur = b.find((s) => isNode(s) && (s.type === 'SwitchStatement' || s.type === 'WithStatement')) ?? null;
      continue;
    }
    return null;
  }
  return null;
}

export function collectFacts(program: AstNode, code: string): Facts {
  const f: Facts = {
    nodes: 0,
    stringLiterals: 0,
    stringChars: 0,
    hexEscapedStrings: 0,
    highEntropyStrings: 0,
    longStrings: 0,
    maxStringLength: 0,
    numericLiterals: 0,
    hexNumericLiterals: 0,
    maxStringArray: 0,
    stringArrays: 0,
    functionNames: new Set(),
    selfReturnAssigns: new Set(),
    rotatorLoops: [],
    literalArgCalls: new Map(),
    generators: 0,
    withStatements: 0,
    maxSwitchCases: 0,
    loopSwitches: [],
    debuggerStatements: 0,
    functionCtorCalls: [],
    dynamicFunctionCtor: 0,
    evalCalls: 0,
    evalPacker: 0,
    evalLiteral: 0,
    evalDynamic: 0,
    fromCharCodeComputed: 0,
    fromCharCodeCalls: 0,
    maxFromCharCodeArgs: 0,
    charCodeAtCalls: 0,
    requireLiteral: new Set(),
    requireDynamic: 0,
    computedAliases: new Map(),
    constructorLiteralLookups: 0,
    emptyFirstArgCalls: new Map(),
    doubleCalls: new Map(),
    integrityRegex: 0,
    selfDefendingRegex: 0,
    antiDebugStrings: 0,
    teaConstant: 0,
  };

  const onString = (n: AstNode, v: string): void => {
    f.stringLiterals++;
    f.stringChars += v.length;
    if (v.length > f.maxStringLength) f.maxStringLength = v.length;
    if (v.length >= 1000) f.longStrings++;
    const raw = n['raw'];
    if (typeof raw === 'string' && HEX_ESC.test(raw)) f.hexEscapedStrings++;
    if (v.length >= 64 && v.length <= 200_000 && strEntropy(v.length > 4096 ? v.slice(0, 4096) : v) >= 4.8) f.highEntropyStrings++;
    if (v.length < 40) {
      if (v === 'debugger' || v === 'debu' || v === 'gger') f.antiDebugStrings++;
      if (v.includes('(((.+)+)+)+$') || v.includes('^([^ ]+( +[^ ]+)+)+[^ ]}')) f.selfDefendingRegex++;
    }
  };

  const onCall = (n: AstNode, isNew: boolean): void => {
    const callee = n['callee'];
    const args = (n['arguments'] as unknown[]) ?? [];
    const name = ident(callee);
    if (name !== null) {
      if (!isNew && !BUILTIN_CALLEES.has(name) && args.length >= 1 && args.length <= 2 && isNumLit(args[0]) && (args.length === 1 || isNumLit(args[1]) || isStringLit(args[1]))) {
        f.literalArgCalls.set(name, (f.literalArgCalls.get(name) ?? 0) + 1);
      }
      if (name === 'Function') {
        const lit = args.length > 0 && args.every(isStringLit);
        if (lit) {
          const last = args[args.length - 1] as AstNode & { value: string };
          f.functionCtorCalls.push({ start: n.start, end: n.end, argCount: args.length, literalArgs: true, bodyLength: last.value.length, params: args.slice(0, -1).map((a) => (a as { value: string }).value), isNew });
        } else if (args.length > 0) f.dynamicFunctionCtor++;
      } else if (name === 'eval' && !isNew) {
        f.evalCalls++;
        const a0 = args[0];
        if (isNode(a0) && a0.type === 'CallExpression' && isNode(a0['callee']) && a0['callee'].type === 'FunctionExpression') {
          const params = ((a0['callee']['params'] as unknown[]) ?? []).map(ident).join(',');
          if (/^p,a,c,k,e(,[a-z]+)?$/.test(params)) f.evalPacker++;
          else f.evalDynamic++;
        } else if (isStringLit(a0)) f.evalLiteral++;
        else if (a0 !== undefined) f.evalDynamic++;
      } else if (name === 'require' && !isNew) {
        const a0 = args[0];
        if (isStringLit(a0)) f.requireLiteral.add(a0.value);
        else if (isNode(a0) && a0.type === 'TemplateLiteral' && ((a0['expressions'] as unknown[]) ?? []).length === 0) {
          /* static template */
        } else if (a0 !== undefined) f.requireDynamic++;
      }
      if (!isNew && args.length >= 1 && isStringLit(args[0]) && args[0].value === '') {
        const e = f.emptyFirstArgCalls.get(name) ?? { count: 0, sample: '' };
        e.count++;
        if (!e.sample) e.sample = code.slice(n.start, Math.min(n.end, n.start + 60));
        f.emptyFirstArgCalls.set(name, e);
      }
    } else if (isNode(callee)) {
      if (callee.type === 'CallExpression' && !isNew) {
        const inner = ident(callee['callee']);
        if (inner !== null) f.doubleCalls.set(inner, (f.doubleCalls.get(inner) ?? 0) + 1);
      } else if (callee.type === 'MemberExpression') {
        const prop = memberName(callee);
        if (prop === 'fromCharCode') {
          f.fromCharCodeCalls++;
          if (args.length > f.maxFromCharCodeArgs) f.maxFromCharCodeArgs = args.length;
          if (args.some((a) => isNode(a) && a.type !== 'Literal' && a.type !== 'SpreadElement' && a.type !== 'Identifier')) f.fromCharCodeComputed++;
        } else if (prop === 'charCodeAt') f.charCodeAtCalls++;
        else if (prop === 'constructor' && args.length > 0 && args.some(isStringLit)) f.constructorLiteralLookups++;
      }
    }
  };

  const onLoop = (n: AstNode): void => {
    const test = n['test'];
    // rotator: while(!![]) { try { ... parseInt ... push(shift()) } catch { push(shift()) } }
    if (isNode(test) && test.type === 'UnaryExpression' && test['operator'] === '!') {
      const a = test['argument'];
      if (isNode(a) && a.type === 'UnaryExpression' && a['operator'] === '!' && isNode(a['argument']) && a['argument'].type === 'ArrayExpression') {
        const body = code.slice(n.start, Math.min(n.end, n.start + 4000));
        if (body.includes('parseInt') && /push/.test(body) && /shift/.test(body)) f.rotatorLoops.push(code.slice(n.start, Math.min(n.end, n.start + 24)) + '…');
      }
    }
    const ls = loopSwitch(n['body']);
    if (ls) {
      const numericSentinel =
        isNode(test) && test.type === 'BinaryExpression' && /^(!==|!=|===|==|<|>)$/.test(test['operator'] as string) && (isNumLit(test['right']) || isNumLit(test['left']));
      f.loopSwitches.push({ start: n.start, end: n.end, cases: countCases(ls.sw), viaWith: ls.viaWith, numericSentinel });
    }
  };

  const stack: unknown[] = [program];
  while (stack.length) {
    const x = stack.pop();
    if (x === null || typeof x !== 'object') continue;
    if (Array.isArray(x)) {
      for (let i = x.length - 1; i >= 0; i--) stack.push(x[i]);
      continue;
    }
    const n = x as AstNode;
    if (typeof n.type !== 'string') continue;
    f.nodes++;
    switch (n.type) {
      case 'Literal': {
        const v = n['value'];
        if (typeof v === 'string') onString(n, v);
        else if (typeof v === 'number') {
          f.numericLiterals++;
          const raw = n['raw'];
          if (typeof raw === 'string' && (raw.startsWith('0x') || raw.startsWith('0X'))) f.hexNumericLiterals++;
          if (v === 0x9e3779b9 || v === 0x61c88647) f.teaConstant++;
        } else if (n['regex'] && typeof n['regex'] === 'object') {
          const pat = (n['regex'] as { pattern?: string }).pattern ?? '';
          if (/\\n\|;\|,/.test(pat) && pat.includes('\\{|\\}')) f.integrityRegex++;
          if (pat.includes('(((.+)+)+)+$')) f.selfDefendingRegex++;
        }
        continue; // leaf
      }
      case 'TemplateElement':
        continue;
      case 'ArrayExpression': {
        const els = n['elements'] as unknown[];
        if (Array.isArray(els) && els.length >= 20) {
          let s = 0;
          for (const e of els) if (isStringLit(e)) s++;
          if (s >= els.length * 0.9) {
            f.stringArrays++;
            if (els.length > f.maxStringArray) f.maxStringArray = els.length;
          }
        }
        break;
      }
      case 'FunctionDeclaration':
      case 'FunctionExpression': {
        if (n['generator']) f.generators++;
        const id = ident(n['id']);
        if (id && n.type === 'FunctionDeclaration') f.functionNames.add(id);
        break;
      }
      case 'VariableDeclarator': {
        const id = ident(n['id']);
        const init = n['init'];
        if (id && isNode(init)) {
          if (init.type === 'FunctionExpression' || init.type === 'ArrowFunctionExpression') f.functionNames.add(id);
          else if (init.type === 'MemberExpression' && init['computed'] && ident(init['object']) && !(isNode(init['property']) && init['property'].type === 'Literal')) {
            f.computedAliases.set(id, { object: ident(init['object'])!, start: n.start, end: n.end });
          }
        }
        break;
      }
      case 'AssignmentExpression': {
        const id = ident(n['left']);
        const right = n['right'];
        if (id && isNode(right)) {
          if (right.type === 'FunctionExpression') {
            const body = (right['body'] as AstNode | undefined)?.['body'] as unknown[] | undefined;
            if (Array.isArray(body) && body.length === 1 && isNode(body[0]) && body[0].type === 'ReturnStatement' && ident(body[0]['argument'])) f.selfReturnAssigns.add(id);
          } else if (right.type === 'MemberExpression' && right['computed'] && ident(right['object']) && !(isNode(right['property']) && right['property'].type === 'Literal')) {
            f.computedAliases.set(id, { object: ident(right['object'])!, start: n.start, end: n.end });
          }
        }
        break;
      }
      case 'MemberExpression': {
        if (n['computed'] && isStringLit(n['property']) && n['property'].value === 'constructor') f.constructorLiteralLookups++;
        break;
      }
      case 'CallExpression':
        onCall(n, false);
        break;
      case 'NewExpression':
        onCall(n, true);
        break;
      case 'WhileStatement':
      case 'DoWhileStatement':
      case 'ForStatement':
        onLoop(n);
        break;
      case 'SwitchStatement': {
        const c = countCases(n);
        if (c > f.maxSwitchCases) f.maxSwitchCases = c;
        break;
      }
      case 'WithStatement':
        f.withStatements++;
        break;
      case 'DebuggerStatement':
        f.debuggerStatements++;
        break;
    }
    for (const k in n) {
      if (k === 'type' || k === 'start' || k === 'end' || k === 'range' || k === 'loc') continue;
      const v = n[k];
      if (v !== null && typeof v === 'object') stack.push(v);
    }
  }
  return f;
}
