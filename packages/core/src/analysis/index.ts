// Static analysis of one layer: oxc-parser AST + esquery YAML rules + IOC extraction + key candidates.
// Never executes sample code. The AST is mutated in place (normalisation + constant folding) and then discarded.
import esquery from 'esquery';
import { visitorKeys } from 'oxc-parser';
import type { Ioc, IocType, LayerAnalysis, RuleHit } from '../types.ts';
import { type AstNode, foldNode, isIdentName, isNode, partialFold, propName, SENTINEL, staticName } from './fold.ts';
import { classifyString, type Found, scanText, type StringCtx, urlPathsFromPartial } from './iocs.ts';
import { KeyCollector } from './keys.ts';
import { LineIndex } from './lines.ts';
import { parseCode } from './parse.ts';
import { extractStrings } from './rawscan.ts';
import { Bindings, isScope } from './resolve.ts';
import { type CompiledRule, compileRule, type Rule } from './rules.ts';

export { loadRules, compileRule, validateRule, parseRegex, RULE_CATEGORIES } from './rules.ts';
export type { Rule, CompiledRule } from './rules.ts';
export { LineIndex } from './lines.ts';
export { parseCode } from './parse.ts';
export { foldNode, partialFold, staticName } from './fold.ts';
export { classifyString, scanText, isValidHostname } from './iocs.ts';
export { extractStrings, unescapeJs } from './rawscan.ts';

export type Dialect = 'jscript' | 'node' | 'browser' | 'unknown';

export interface AnalyzeCodeOptions {
  rules: Rule[];
  dialect?: Dialect;
  /** Max hits recorded per rule per layer (default 200). */
  maxHitsPerRule?: number;
}

const VK = visitorKeys as Record<string, readonly string[]>;
const ESQ_OPTS = {
  visitorKeys: VK,
  fallback: (n: { type: string }) => [...(VK[n.type] ?? [])],
} as unknown as esquery.ESQueryOptions;

const NET_CALLEE = /^(?:URL|request|get|post|put|fetch|open|connect|createConnection|ajax|axios|got|WebSocket|io|lookup|resolve4|resolve6|sendBeacon|XMLHttpRequest|download|upload)$/;
const NET_PROP = /^(?:path|url|uri|href|pathname|endpoint|baseURL|baseUrl|route|host|hostname)$/;
const NET_NAME = /(?:host|url|uri|base|server|origin|endpoint|domain|api|c2|cnc|gate|panel)|^_?[Hh]\d?$/i;
const CREATE_OBJECT = /^(?:CreateObject|GetObject)$/;
const MAX_CONTEXT = 120;
const MAX_DEPTH = 2000; // AST nesting walked recursively; deeper subtrees are skipped and force the raw-text fallback

interface Pending {
  c: CompiledRule;
  node: AstNode;
}

class IocSink {
  readonly map = new Map<string, Ioc>();
  private readonly code: string;
  private readonly lines: LineIndex;
  private readonly layer: string;
  constructor(code: string, lines: LineIndex, layer: string) {
    this.code = code;
    this.lines = lines;
    this.layer = layer;
  }

  add(f: Found, source: Ioc['source'], start: number, end: number, onlyNew = false): void {
    const value = f.type === 'domain' || f.type === 'email' ? f.value.toLowerCase() : f.value;
    const key = f.type + '\0' + value;
    const prev = this.map.get(key);
    // free-text scans report offsets relative to the scanned text, which starts at `start`
    const off = f.index !== undefined && (source === 'comment' || source === 'raw-text') ? start + f.index : start;
    if (prev) {
      if (onlyNew) return;
      prev.count = (prev.count ?? 1) + 1;
      // keep the first occurrence in source order (comments are scanned after the AST walk)
      if (prev.pos && off < prev.pos.offset) {
        prev.pos = this.lines.pos(off);
        prev.source = source;
        prev.context = snippet(this.code, off, Math.max(off, end));
      }
      return;
    }
    const ioc: Ioc = { type: f.type, value, layer: this.layer, pos: this.lines.pos(off), source, context: snippet(this.code, off, Math.max(off, end)), count: 1 };
    if (f.note) ioc.note = f.note;
    this.map.set(key, ioc);
  }

  addAll(found: Found[], source: Ioc['source'], start: number, end: number, onlyNew = false): void {
    for (const f of found) this.add(f, source, start, end, onlyNew);
  }
}

function snippet(code: string, start: number, end: number, max = MAX_CONTEXT): string {
  const from = Math.max(0, start - 30);
  const to = Math.min(code.length, Math.max(end, start) + 30, from + max);
  return code.slice(from, to).replace(/\s+/g, ' ').trim();
}

/** Symbolic values for well-known path bases in partial folds. */
export function symbolic(n: AstNode): string | undefined {
  if (n.type === 'CallExpression' && n.callee?.type === 'MemberExpression' && n.arguments.length === 1 && propName(n.callee) === 'ExpandEnvironmentStrings') {
    const a = n.arguments[0];
    if (a?.type === 'Literal' && typeof a.value === 'string') return a.value;
  }
  if (n.type === 'CallExpression' && n.callee?.type === 'MemberExpression' && n.arguments.length === 0) {
    const p = propName(n.callee);
    if (p === 'homedir') return '~';
    if (p === 'tmpdir') return '<tmpdir>';
    if (p === 'cwd') return '<cwd>';
  }
  if (n.type === 'MemberExpression') {
    const s = staticName(n);
    const m = s && /^process\.env\.([A-Za-z_]\w*)$/.exec(s);
    if (m) return m[1] === 'HOME' || m[1] === 'USERPROFILE' ? '~' : `%${m[1]}%`;
  }
  if (n.type === 'Identifier' && (n.name === '__dirname' || n.name === '__filename')) return `<${n.name}>`;
  return undefined;
}

function calleeLast(n: AstNode): string | undefined {
  const c = n.callee;
  if (!c) return undefined;
  if (c.type === 'Identifier') return c.name;
  if (c.type === 'MemberExpression') return propName(c);
  return undefined;
}

export function analyzeCode(code: string, layerId: string, opts: AnalyzeCodeOptions): LayerAnalysis {
  const t0 = performance.now();
  const dialect = opts.dialect ?? 'unknown';
  const maxHits = opts.maxHitsPerRule ?? 200;
  const lines = new LineIndex(code);
  const parsed = parseCode(code);
  const tParse = performance.now();

  // rule dispatch by subject node type
  const byType = new Map<string, CompiledRule[]>();
  const anyType: CompiledRule[] = [];
  for (const rule of opts.rules) {
    if (rule.dialects && dialect !== 'unknown' && !rule.dialects.includes(dialect)) continue;
    const c = compileRule(rule);
    if (!c.subjectTypes) anyType.push(c);
    else
      for (const t of c.subjectTypes) {
        const a = byType.get(t);
        if (a) a.push(c);
        else byType.set(t, [c]);
      }
  }

  const sink = new IocSink(code, lines, layerId);
  const bindings = new Bindings();
  const keys = new KeyCollector();
  const pending: Pending[] = [];
  const ancestry: AstNode[] = []; // parent first (esquery convention)
  const scopes: AstNode[] = [];
  const typeCache = new Map<string, CompiledRule[]>();

  const rulesFor = (type: string): CompiledRule[] => {
    let r = typeCache.get(type);
    if (!r) {
      r = [...(byType.get(type.toLowerCase()) ?? []), ...anyType];
      typeCache.set(type, r);
    }
    return r;
  };

  const runRules = (node: AstNode): void => {
    const rs = rulesFor(node.type);
    for (let i = 0; i < rs.length; i++) {
      const c = rs[i]!;
      if (esquery.matches(node as never, c.selector, ancestry as never, ESQ_OPTS)) pending.push({ c, node });
    }
  };

  /** Network/ProgID context of a string node from its ancestors. */
  const contextOf = (node: AstNode): StringCtx => {
    const ctx: StringCtx = { kind: 'literal' };
    let child = node;
    for (let i = 0; i < ancestry.length && i < 6; i++) {
      const a = ancestry[i]!;
      if ((a.type === 'CallExpression' || a.type === 'NewExpression') && a.callee !== child) {
        const name = calleeLast(a);
        if (name && NET_CALLEE.test(name)) ctx.network = true;
        if (i === 0 && a.arguments[0] === child && (name === 'ActiveXObject' || (name && CREATE_OBJECT.test(name)))) ctx.progid = true;
        break;
      }
      if (a.type === 'Property' && a.value === child) {
        const k = a.key?.type === 'Identifier' ? a.key.name : a.key?.type === 'Literal' ? String(a.key.value) : '';
        if (NET_PROP.test(k)) ctx.network = true;
        break;
      }
      if (a.type === 'BinaryExpression' && a.operator === '+') {
        const other = a.left === child ? a.right : a.left;
        if (other.type === 'Literal' && typeof other.value === 'string' && /^(?:https?|wss?):\/\//i.test(other.value)) ctx.network = true;
        else if (isNetName(other)) ctx.network = true;
        child = a;
        continue;
      }
      if (a.type === 'AssignmentExpression' || a.type === 'VariableDeclarator') {
        const target = a.type === 'AssignmentExpression' ? a.left : a.id;
        const n = target?.type === 'Identifier' ? target.name : target?.type === 'MemberExpression' ? propName(target) : undefined;
        if (n && /(?:url|uri|endpoint|path)$/i.test(n)) ctx.network = true;
        break;
      }
      if (a.type === 'TemplateLiteral' || a.type === 'ConditionalExpression' || a.type === 'LogicalExpression' || a.type === 'ArrayExpression') {
        child = a;
        continue;
      }
      break;
    }
    return ctx;
  };

  const isNetName = (n: AstNode): boolean => {
    const s = staticName(n);
    if (s) {
      const last = s.slice(s.lastIndexOf('.') + 1);
      if (NET_NAME.test(last)) return true;
    }
    if (n.type === 'Identifier') {
      for (const r of bindings.resolve(n).slice(0, 4)) {
        if (r === n) continue;
        const rs = staticName(r);
        if (rs && NET_NAME.test(rs.slice(rs.lastIndexOf('.') + 1))) return true;
        if (r.type === 'Literal' && typeof r.value === 'string' && /^(?:https?|wss?):\/\//i.test(r.value)) return true;
      }
    }
    return false;
  };

  /** symbolic() plus one-hop identifier resolution (`const home = os.homedir(); home + "/.ssh"`). */
  const sym = (n: AstNode): string | undefined => {
    const direct = symbolic(n);
    if (direct !== undefined || n.type !== 'Identifier') return direct;
    const rs = bindings.resolve(n);
    if (rs.length !== 1 || rs[0] === n) return undefined;
    const r = rs[0]!;
    const f = r.type === 'Literal' && typeof r.value === 'string' ? r.value : undefined;
    return f ?? symbolic(r);
  };

  const found: Found[] = [];
  const emitString = (value: string, node: AstNode, source: Ioc['source'], ctx?: StringCtx): void => {
    if (value.length < 2) return;
    found.length = 0;
    classifyString(value, ctx ?? contextOf(node), found);
    if (found.length) sink.addAll(found, source, node.start, node.end);
  };

  const emitPartial = (node: AstNode): void => {
    const p = partialFold(node, sym);
    if (p === undefined || p.length < 2) return;
    found.length = 0;
    if (p.includes(SENTINEL)) {
      urlPathsFromPartial(p, contextOf(node).network === true, found);
      // scheme URLs with a static host but dynamic tail: 'https://host/' + x
      scanText(p, found);
    } else {
      classifyString(p, contextOf(node), found);
    }
    // env-vars inside symbolic folds come from our own placeholders (process.env.X -> %X%), not from the sample
    if (found.length) sink.addAll(found.filter((f) => f.type !== 'env-var'), 'concat-folded', node.start, node.end);
  };

  const replaceInParent = (parent: AstNode, key: string, index: number, lit: AstNode): void => {
    if (index >= 0) parent[key][index] = lit;
    else parent[key] = lit;
  };

  const exit = (node: AstNode, parent: AstNode | null, key: string, index: number): void => {
    const t = node.type;
    // normalise x["prop"] -> x.prop so `callee.property.name` selectors see bracket access too
    if (t === 'MemberExpression' && node.computed && node.property?.type === 'Literal' && typeof node.property.value === 'string' && isIdentName(node.property.value)) {
      node.computed = false;
      node.property = { type: 'Identifier', name: node.property.value, start: node.property.start, end: node.property.end, _p: node };
    }
    bindings.record(node, scopes[scopes.length - 1] ?? node);
    keys.visit(node);

    // IOC extraction
    if (t === 'Literal') {
      if (typeof node.value === 'string' && !(parent?.type === 'Property' && parent.key === node && !parent.computed)) emitString(node.value, node, 'string-literal');
    } else if (t === 'TemplateElement') {
      const v = node.value?.cooked;
      if (typeof v === 'string') emitString(v, node, 'template');
    } else if (t === 'TemplateLiteral' && node.expressions.length) {
      emitPartial(node);
    } else if (t === 'MemberExpression') {
      if (!node.computed && node.object?.type === 'MemberExpression' && staticName(node.object) === 'process.env') {
        sink.add({ type: 'env-var' as IocType, value: `process.env.${node.property.name}` }, 'ast', node.start, node.end);
      }
    } else if (t === 'CallExpression' && node.arguments.length >= 2 && node.callee?.type === 'MemberExpression') {
      const p = propName(node.callee);
      if ((p === 'join' || p === 'resolve') && /(?:^|\.)path$|^[a-z]$/i.test(staticName(node.callee.object) ?? '')) {
        const parts = node.arguments.map((a: AstNode) => foldNode(a) ?? sym(a));
        if (parts.every((x: string | undefined) => x !== undefined) && parts.some((x: string) => /^(?:~|<tmpdir>|%\w+%|<__dirname>)$/.test(x))) {
          found.length = 0;
          classifyString(parts.join('/').replace(/\/{2,}/g, '/'), { kind: 'literal' }, found);
          sink.addAll(found.filter((f) => f.type !== 'env-var'), 'concat-folded', node.start, node.end);
        }
      }
    }

    // rules (bottom-up: the subtree is already normalised and folded)
    runRules(node);

    // constant folding: replace the node by a synthetic literal in its parent
    if (parent && (t === 'BinaryExpression' || t === 'TemplateLiteral' || t === 'CallExpression')) {
      const v = foldNode(node);
      if (v !== undefined) {
        const lit: AstNode = { type: 'Literal', value: v, raw: JSON.stringify(v), start: node.start, end: node.end, folded: true, _p: parent };
        replaceInParent(parent, key, index, lit);
        // intermediate prefixes of a left-nested `+` chain are not scanned (quadratic, and only the full value matters)
        const intermediate = key === 'left' && parent.type === 'BinaryExpression' && parent.operator === '+';
        if (!intermediate) {
          if (t !== 'TemplateLiteral') emitString(v, lit, 'concat-folded');
          if (rulesFor('Literal').length) runRules(lit);
        }
        return;
      }
      if (t === 'BinaryExpression' && node.operator === '+' && !(parent.type === 'BinaryExpression' && parent.operator === '+')) emitPartial(node);
    }
  };

  let truncated = false;

  /**
   * Long `a + b + c + ...` chains are left-nested: walk their left spine iteratively so that thousands of
   * concatenated fragments neither overflow the stack nor hit the depth guard. Intermediate spine nodes are not put
   * on the ancestry (ancestry[0] for a fragment is its own `+` node, then the chain's outer parent).
   */
  const walkPlusChain = (root: AstNode, parent: AstNode | null, key: string, index: number, depth: number): void => {
    const spine: AstNode[] = [root];
    for (let n = root.left; n?.type === 'BinaryExpression' && n.operator === '+'; n = n.left) spine.push(n);
    // parent links first: fragments resolve identifiers through the whole `_p` chain
    for (let i = 0; i < spine.length; i++) spine[i]!._p = i > 0 ? spine[i - 1] : (parent ?? undefined);
    for (let i = spine.length - 1; i >= 0; i--) {
      const n = spine[i]!;
      const p = i > 0 ? spine[i - 1]! : parent;
      ancestry.unshift(n);
      if (i === spine.length - 1 && isNode(n.left)) walk(n.left, n, 'left', -1, depth + 1);
      if (isNode(n.right)) walk(n.right, n, 'right', -1, depth + 1);
      ancestry.shift();
      exit(n, p, i > 0 ? 'left' : key, i > 0 ? -1 : index);
    }
  };

  // recursive walk (recursion depth = AST depth, guarded; `+` chains are iterative)
  const walk = (node: AstNode, parent: AstNode | null, key: string, index: number, depth: number): void => {
    if (node.type === 'BinaryExpression' && node.operator === '+' && node.left?.type === 'BinaryExpression' && node.left.operator === '+') {
      walkPlusChain(node, parent, key, index, depth);
      return;
    }
    node._p = parent ?? undefined;
    const scope = isScope(node);
    if (scope) scopes.push(node);
    const keysOf = VK[node.type];
    if (keysOf && depth >= MAX_DEPTH) truncated = true;
    if (keysOf && depth < MAX_DEPTH) {
      ancestry.unshift(node);
      for (let k = 0; k < keysOf.length; k++) {
        const ck = keysOf[k]!;
        const child = node[ck];
        if (Array.isArray(child)) {
          for (let i = 0; i < child.length; i++) {
            const c = child[i];
            if (isNode(c)) walk(c, node, ck, i, depth + 1);
          }
        } else if (isNode(child)) walk(child, node, ck, -1, depth + 1);
      }
      ancestry.shift();
    }
    if (scope) scopes.pop();
    exit(node, parent, key, index);
  };

  const program = parsed.program;
  scopes.push(program);
  try {
    walk(program, null, '', -1, 0);
  } catch (e) {
    parsed.remainingErrors.push({ message: `analysis walk aborted: ${(e as Error).message}` });
  }
  for (const c of parsed.comments) {
    found.length = 0;
    scanText(c.value, found);
    if (found.length) sink.addAll(found, 'comment', c.start + 2, c.end);
  }
  const tWalk = performance.now();

  // finalise rule hits (captures need complete bindings)
  const hits: RuleHit[] = [];
  const perRule = new Map<string, number>();
  const hitKeys = new Set<string>();
  for (const { c, node } of pending) {
    const n = perRule.get(c.rule.id) ?? 0;
    if (n >= maxHits) continue;
    const values: Record<string, string> = {};
    let ok = true;
    for (const [name, segs] of c.capture) {
      const v = captureValue(node, segs, code, bindings, sym);
      if (v !== undefined) values[name] = v;
    }
    for (const [name, re] of c.where) {
      const v = values[name];
      if (v === undefined || !re.test(v)) {
        ok = false;
        break;
      }
    }
    if (ok) {
      for (const [name, re] of c.unless) {
        const v = values[name];
        if (v !== undefined && re.test(v)) {
          ok = false;
          break;
        }
      }
    }
    if (!ok) continue;
    perRule.set(c.rule.id, n + 1);
    const hit: RuleHit = {
      rule: c.rule.id,
      title: c.rule.title,
      category: c.rule.category,
      severity: c.rule.severity,
      layer: layerId,
      pos: lines.pos(node.start),
      snippet: snippet(code, node.start, Math.min(node.end, node.start + 160), 160),
    };
    if (Object.keys(values).length) hit.values = values;
    const dk = `${hit.rule}\0${hit.pos.line}\0${JSON.stringify(values)}`;
    if (hitKeys.has(dk)) continue;
    hitKeys.add(dk);
    hits.push(hit);
  }
  hits.sort((a, b) => a.pos.offset - b.pos.offset);
  const keyCandidates = keys.resolve(bindings);
  const tFinal = performance.now();

  // raw-text fallback when the AST is missing or partial
  if (truncated) parsed.remainingErrors.push({ message: `AST deeper than ${MAX_DEPTH} levels: subtrees skipped, raw-text scan used` });
  const fallback = parsed.remainingErrors.length > 0 || parsed.blankedLines.length > 0 || parsed.coverage < 0.9;
  if (fallback) {
    const strings = extractStrings(code);
    for (const s of strings) {
      if (s.value.length < 4) continue;
      found.length = 0;
      classifyString(s.value, { kind: 'literal' }, found);
      sink.addAll(found, 'raw-text', s.start + 1, s.end, true);
    }
    // `"Wscr" + "ipt.Shell"` split across literals: join runs of literals separated only by `+`
    for (let i = 0; i < strings.length; ) {
      let j = i;
      let joined = strings[i]!.value;
      while (j + 1 < strings.length && joined.length < 1 << 20 && /^\s*\+\s*$/.test(code.slice(strings[j]!.end, strings[j + 1]!.start))) {
        j++;
        joined += strings[j]!.value;
      }
      if (j > i && joined.length >= 4) {
        found.length = 0;
        classifyString(joined, { kind: 'literal' }, found);
        sink.addAll(found, 'raw-text', strings[i]!.start, strings[j]!.end, true);
      }
      i = j + 1;
    }
    found.length = 0;
    scanText(code, found);
    for (const f of found) sink.add(f, 'raw-text', 0, (f.index ?? 0) + f.value.length, true);
  }
  const tEnd = performance.now();

  const iocs = [...sink.map.values()].sort((a, b) => (a.pos?.offset ?? 0) - (b.pos?.offset ?? 0));
  return {
    parse: {
      ok: parsed.errors.length === 0,
      errors: parsed.errors.map((e) => (e.offset !== undefined ? { message: e.message, pos: lines.pos(e.offset) } : { message: e.message })),
      fallback,
      ms: round(tParse - t0),
      sourceType: parsed.sourceType,
      blankedLines: parsed.blankedLines,
      coverage: Math.round(parsed.coverage * 1000) / 1000,
    },
    iocs,
    hits,
    keyCandidates,
    timing: { parse: round(tParse - t0), walk: round(tWalk - tParse), finalize: round(tFinal - tWalk), fallback: round(tEnd - tFinal), total: round(tEnd - t0) },
  };
}

function round(ms: number): number {
  return Math.round(ms * 10) / 10;
}

/** Resolve a capture path against a node and turn the result into a string. */
function captureValue(node: AstNode, segs: string[], code: string, b: Bindings, sym: Sym): string | undefined {
  let cur: unknown = node;
  for (const s of segs) {
    if (s === '$text') {
      if (!isNode(cur)) return undefined;
      return code.slice(cur.start, Math.min(cur.end, cur.start + 300)).replace(/\s+/g, ' ').slice(0, 200);
    }
    if (s === '$name') {
      if (!isNode(cur)) return undefined;
      return staticName(cur) ?? (cur.type === 'MemberExpression' ? propName(cur) : undefined);
    }
    if (cur === null || cur === undefined || typeof cur !== 'object') return undefined;
    cur = (cur as Record<string, unknown>)[s];
  }
  return stringify(cur, code, b, sym);
}

type Sym = (n: AstNode) => string | undefined;

function stringify(v: unknown, code: string, b: Bindings, sym: Sym): string | undefined {
  if (v === undefined || v === null) return undefined;
  if (typeof v === 'string') return v;
  if (typeof v === 'number' || typeof v === 'boolean' || typeof v === 'bigint') return String(v);
  if (v instanceof RegExp) return String(v);
  if (Array.isArray(v)) return String(v.length);
  if (!isNode(v)) return undefined;
  const f = foldNode(v);
  if (f !== undefined) return f;
  if (v.type === 'Literal') return v.raw ?? String(v.value);
  if (v.type === 'Identifier') {
    const rs = b.resolve(v);
    if (rs.length === 1 && rs[0] !== v && rs[0]!.type !== 'Identifier' && !isScope(rs[0]!)) return stringify(rs[0], code, b, sym);
    return v.name;
  }
  if (v.type === 'TemplateLiteral' || (v.type === 'BinaryExpression' && v.operator === '+')) {
    const p = partialFold(v, sym);
    if (p !== undefined) return p.split(SENTINEL).join('${…}');
  }
  const s = staticName(v);
  if (s !== undefined) return s;
  return code.slice(v.start, Math.min(v.end, v.start + 160)).replace(/\s+/g, ' ').slice(0, 120);
}
