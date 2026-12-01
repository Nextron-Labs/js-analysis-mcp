// YAML rule loading, validation and compilation (selectors parsed once).
import fs from 'node:fs';
import path from 'node:path';
import esquery from 'esquery';
import YAML from 'yaml';

export const RULE_CATEGORIES = [
  'execution',
  'network',
  'persistence',
  'credential-access',
  'collection',
  'discovery',
  'evasion',
  'obfuscation',
  'exfiltration',
  'impact',
  'defense-evasion',
] as const;
export const RULE_SEVERITIES = ['info', 'low', 'medium', 'high'] as const;
export const RULE_DIALECTS = ['jscript', 'node', 'browser'] as const;

export interface Rule {
  id: string;
  title: string;
  category: string;
  severity: 'info' | 'low' | 'medium' | 'high';
  dialects?: ('jscript' | 'node' | 'browser')[];
  selector: string;
  /** name -> dotted path relative to the matched node (e.g. `arguments.0`, `callee.property.name`, `$text`). */
  capture?: Record<string, string>;
  /** name -> regex (`/pat/flags` or plain pattern) the captured value must match. */
  where?: Record<string, string>;
  /** name -> regex the captured value must NOT match (a missing capture counts as "not matching"). */
  unless?: Record<string, string>;
  description?: string;
  /** Free-form tags, e.g. ATT&CK technique ids. */
  tags?: string[];
  file?: string;
}

export interface CompiledRule {
  rule: Rule;
  selector: esquery.Selector;
  /** Lower-cased node types the selector's subject can have; null = any node type. */
  subjectTypes: string[] | null;
  capture: [string, string[]][];
  where: [string, RegExp][];
  unless: [string, RegExp][];
}

const ALLOWED_KEYS = new Set(['id', 'title', 'category', 'severity', 'dialects', 'selector', 'capture', 'where', 'unless', 'description', 'tags', 'file']);
const PATH_RE = /^(\$text|\$name|[A-Za-z_$][\w$]*|\d+)(\.([A-Za-z_$][\w$]*|\d+|\$text|\$name))*$/;
const ID_RE = /^[a-z0-9][a-z0-9-]*$/;

const compiled = new WeakMap<Rule, CompiledRule>();

/** Parse `/pat/flags` or a plain pattern. */
export function parseRegex(src: string): RegExp {
  const m = /^\/(.*)\/([dgimsuvy]*)$/s.exec(src);
  if (m) return new RegExp(m[1]!, m[2]!.replace(/[gy]/g, ''));
  return new RegExp(src);
}

type Sel = { type: string; [k: string]: unknown };

/** Node types the subject (rightmost compound) can have, or null when unconstrained. */
function subjectTypes(sel: Sel): string[] | null {
  switch (sel.type) {
    case 'identifier':
      return [String(sel.value).toLowerCase()];
    case 'child':
    case 'descendant':
    case 'sibling':
    case 'adjacent':
      return subjectTypes(sel.right as Sel);
    case 'compound': {
      let best: string[] | null = null;
      for (const s of sel.selectors as Sel[]) {
        const t = subjectTypes(s);
        if (t && (!best || t.length < best.length)) best = t;
      }
      return best;
    }
    case 'matches': {
      const out = new Set<string>();
      for (const s of sel.selectors as Sel[]) {
        const t = subjectTypes(s);
        if (!t) return null;
        for (const x of t) out.add(x);
      }
      return [...out];
    }
    default:
      return null;
  }
}

function hasSubjectMarker(sel: unknown): boolean {
  if (!sel || typeof sel !== 'object') return false;
  if ((sel as { subject?: boolean }).subject) return true;
  for (const v of Object.values(sel)) {
    if (Array.isArray(v) ? v.some(hasSubjectMarker) : typeof v === 'object' && hasSubjectMarker(v)) return true;
  }
  return false;
}

function fail(file: string | undefined, id: string | undefined, reason: string): never {
  throw new Error(`invalid rule${id ? ` '${id}'` : ''}${file ? ` in ${file}` : ''}: ${reason}`);
}

function stringMap(v: unknown, key: string, file?: string, id?: string): Record<string, string> | undefined {
  if (v === undefined) return undefined;
  if (!v || typeof v !== 'object' || Array.isArray(v)) fail(file, id, `'${key}' must be a mapping of name -> string`);
  const out: Record<string, string> = {};
  for (const [k, val] of Object.entries(v as Record<string, unknown>)) {
    if (typeof val !== 'string' || !val) fail(file, id, `'${key}.${k}' must be a non-empty string`);
    out[k] = val;
  }
  return out;
}

/** Validate a raw rule object and return a normalised Rule. Throws with file + reason. */
export function validateRule(raw: unknown, file?: string): Rule {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) fail(file, undefined, 'rule must be a mapping');
  const r = raw as Record<string, unknown>;
  const id = typeof r.id === 'string' ? r.id : undefined;
  for (const k of Object.keys(r)) if (!ALLOWED_KEYS.has(k)) fail(file, id, `unknown key '${k}'`);
  if (!id || !ID_RE.test(id)) fail(file, id, `'id' must match ${ID_RE}`);
  for (const k of ['title', 'selector'] as const) if (typeof r[k] !== 'string' || !(r[k] as string).trim()) fail(file, id, `'${k}' is required`);
  if (!RULE_CATEGORIES.includes(r.category as never)) fail(file, id, `'category' must be one of ${RULE_CATEGORIES.join('|')}`);
  if (!RULE_SEVERITIES.includes(r.severity as never)) fail(file, id, `'severity' must be one of ${RULE_SEVERITIES.join('|')}`);
  if (r.dialects !== undefined) {
    if (!Array.isArray(r.dialects) || !r.dialects.length || !r.dialects.every((d) => RULE_DIALECTS.includes(d as never))) {
      fail(file, id, `'dialects' must be a non-empty list of ${RULE_DIALECTS.join('|')}`);
    }
  }
  if (r.description !== undefined && typeof r.description !== 'string') fail(file, id, `'description' must be a string`);
  if (r.tags !== undefined && (!Array.isArray(r.tags) || !r.tags.every((t) => typeof t === 'string'))) fail(file, id, `'tags' must be a list of strings`);
  const capture = stringMap(r.capture, 'capture', file, id);
  const where = stringMap(r.where, 'where', file, id);
  const unless = stringMap(r.unless, 'unless', file, id);
  const rule: Rule = {
    id,
    title: (r.title as string).trim(),
    category: r.category as string,
    severity: r.severity as Rule['severity'],
    selector: (r.selector as string).trim(),
  };
  if (r.dialects) rule.dialects = r.dialects as Rule['dialects'];
  if (capture) rule.capture = capture;
  if (where) rule.where = where;
  if (unless) rule.unless = unless;
  if (typeof r.description === 'string') rule.description = r.description.trim();
  if (r.tags) rule.tags = r.tags as string[];
  if (file ?? r.file) rule.file = (file ?? r.file) as string;
  compileRule(rule);
  return rule;
}

/** Compile (and validate) a rule; cached per rule object. */
export function compileRule(rule: Rule): CompiledRule {
  const hit = compiled.get(rule);
  if (hit) return hit;
  const { file, id } = rule;
  let selector: esquery.Selector;
  try {
    selector = esquery.parse(rule.selector);
  } catch (e) {
    fail(file, id, `bad selector: ${(e as Error).message}`);
  }
  if (hasSubjectMarker(selector)) fail(file, id, `subject marker '!' is not supported`);
  const capture: [string, string[]][] = [];
  for (const [name, p] of Object.entries(rule.capture ?? {})) {
    if (!PATH_RE.test(p)) fail(file, id, `bad capture path '${p}' for '${name}'`);
    capture.push([name, p.split('.')]);
  }
  const regexes = (m: Record<string, string> | undefined, key: string): [string, RegExp][] =>
    Object.entries(m ?? {}).map(([name, src]) => {
      if (!rule.capture || !(name in rule.capture)) fail(file, id, `'${key}.${name}' refers to an unknown capture`);
      try {
        return [name, parseRegex(src)];
      } catch (e) {
        fail(file, id, `bad regex in '${key}.${name}': ${(e as Error).message}`);
      }
    });
  const c: CompiledRule = {
    rule,
    selector,
    subjectTypes: subjectTypes(selector as unknown as Sel),
    capture,
    where: regexes(rule.where, 'where'),
    unless: regexes(rule.unless, 'unless'),
  };
  compiled.set(rule, c);
  return c;
}

function listYaml(dir: string): string[] {
  const out: string[] = [];
  for (const ent of fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
    const p = path.join(dir, ent.name);
    if (ent.isDirectory()) out.push(...listYaml(p));
    else if (ent.isFile() && /\.ya?ml$/i.test(ent.name)) out.push(p);
  }
  return out;
}

/** Load YAML rules from directories (recursively). One rule or a list of rules per file. Invalid rules throw. */
export function loadRules(dirs: string[]): Rule[] {
  const rules: Rule[] = [];
  const seen = new Map<string, string>();
  for (const dir of dirs) {
    for (const file of listYaml(dir)) {
      let doc: unknown;
      try {
        doc = YAML.parse(fs.readFileSync(file, 'utf8'));
      } catch (e) {
        throw new Error(`invalid rule file ${file}: ${(e as Error).message}`);
      }
      if (doc == null) continue;
      for (const raw of Array.isArray(doc) ? doc : [doc]) {
        const rule = validateRule(raw, file);
        const prev = seen.get(rule.id);
        if (prev) throw new Error(`invalid rule '${rule.id}' in ${file}: duplicate id (also in ${prev})`);
        seen.set(rule.id, file);
        rules.push(rule);
      }
    }
  }
  return rules;
}
