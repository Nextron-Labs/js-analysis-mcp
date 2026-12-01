// Script containers: .wsf (XML jobs), .hta/.html (<script> blocks, event handlers), JSON with embedded JS.
// Pure text extraction; nothing is executed.
import type { Indicator, IngestedScript } from '../types.ts';
import { looksLikeJs } from '../triage/parse.ts';
import { decodeJScriptEncode } from './jscript-encode.ts';
import { decodeText, isBinaryText } from './text.ts';
import { rankXorKeys } from './xor.ts';

export interface ContainerResult {
  scripts: IngestedScript[];
  indicators: Indicator[];
}

export function sniffWsf(text: string): boolean {
  const head = text.slice(0, 4096).replace(/^\s+/, '').toLowerCase();
  return /^(<\?xml[^>]*\?>\s*)?(<!--[\s\S]*?-->\s*)*<(job|package)\b/.test(head) || (/^<\?xml/.test(head) && /<job\b/.test(text.slice(0, 65536).toLowerCase()));
}

export function sniffHtml(text: string): boolean {
  const head = text.slice(0, 4096).replace(/^\s+/, '').toLowerCase();
  return /^(<!doctype html|<html\b|<head\b|<body\b|<hta:application\b|<script\b|<meta\b|<title\b|<!--)/.test(head) && /<script\b|<hta:application\b|\son[a-z]+\s*=/.test(text.slice(0, 1 << 20).toLowerCase());
}

function attr(attrs: string, name: string): string | undefined {
  const m = new RegExp(`(?:^|\\s)${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, 'i').exec(attrs);
  return m ? (m[1] ?? m[2] ?? m[3] ?? '') : undefined;
}

function decodeEntities(s: string): string {
  return s.replace(/&(#x[0-9a-f]+|#\d+|lt|gt|amp|quot|apos);/gi, (all, e: string) => {
    const l = e.toLowerCase();
    if (l === 'lt') return '<';
    if (l === 'gt') return '>';
    if (l === 'amp') return '&';
    if (l === 'quot') return '"';
    if (l === 'apos') return "'";
    const cp = l.startsWith('#x') ? parseInt(l.slice(2), 16) : parseInt(l.slice(1), 10);
    return Number.isFinite(cp) && cp >= 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : all;
  });
}

function stripCdata(s: string): { text: string; cdata: boolean } {
  let cdata = false;
  const text = s.replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, (_a, inner: string) => {
    cdata = true;
    return inner;
  });
  return { text, cdata };
}

type Lang = 'js' | 'js-encoded' | 'vbs' | 'vbs-encoded' | 'other';

function classifyLang(language: string | undefined, type: string | undefined, defaultJs: boolean): Lang {
  const v = (language ?? type ?? '').trim().toLowerCase();
  if (!v) return defaultJs ? 'js' : 'other';
  if (/jscript\.encode/.test(v)) return 'js-encoded';
  if (/vbscript\.encode/.test(v)) return 'vbs-encoded';
  if (/vbs|vbscript/.test(v)) return 'vbs';
  if (/^(text\/|application\/)?(x-)?(javascript|jscript|ecmascript|livescript)[\d.]*$|^module$|^text\/babel$|^jscript|^javascript/.test(v)) return 'js';
  return 'other';
}

interface RawBlock {
  attrs: string;
  body: string;
  selfClosing: boolean;
}

function scriptBlocks(text: string): RawBlock[] {
  const out: RawBlock[] = [];
  const re = /<script\b([^>]*?)(\/?)>/gi;
  const closeRe = /<\/script/gi;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text))) {
    const attrs = m[1] ?? '';
    if (m[2] === '/') {
      out.push({ attrs, body: '', selfClosing: true });
      continue;
    }
    const bodyStart = m.index + m[0].length;
    closeRe.lastIndex = bodyStart;
    const cm = closeRe.exec(text);
    const close = cm ? cm.index : -1;
    const bodyEnd = close < 0 ? text.length : close;
    out.push({ attrs, body: text.slice(bodyStart, bodyEnd), selfClosing: false });
    re.lastIndex = bodyEnd;
  }
  return out;
}

function handleEncoded(body: string, where: string, indicators: Indicator[]): string {
  const { text, blocks } = decodeJScriptEncode(body);
  for (const b of blocks) {
    indicators.push({
      id: 'jscript-encode',
      detail: `${where}: screnc block of ${b.decoded.length} chars decoded${b.checksumOk ? '' : ' (checksum mismatch)'}`,
      severity: 'medium',
    });
    if (!b.checksumOk) indicators.push({ id: 'jscript-encode-checksum-mismatch', detail: where, severity: 'low' });
  }
  return text;
}

/** .wsf: one script per JScript <script> element of every <job>. */
export function extractWsf(text: string): ContainerResult {
  const scripts: IngestedScript[] = [];
  const indicators: Indicator[] = [];
  const strictXml = /^\s*<\?xml/i.test(text);
  let n = 0;
  for (const blk of scriptBlocks(text)) {
    n++;
    const where = `wsf <script> #${n}`;
    const lang = classifyLang(attr(blk.attrs, 'language'), attr(blk.attrs, 'type'), false);
    const src = attr(blk.attrs, 'src');
    if (src !== undefined) indicators.push({ id: 'external-script-src', detail: `${where}: src=${src.slice(0, 200)}`, severity: 'medium' });
    if (lang === 'vbs' || lang === 'vbs-encoded') {
      indicators.push({ id: 'vbscript-block', detail: `${where}: language=${attr(blk.attrs, 'language') ?? ''} (not analysed)`, severity: 'medium' });
      continue;
    }
    if (lang === 'other') {
      indicators.push({ id: 'unknown-script-language', detail: `${where}: ${attr(blk.attrs, 'language') ?? attr(blk.attrs, 'type') ?? '(none)'}`, severity: 'low' });
      continue;
    }
    const { text: body0, cdata } = stripCdata(blk.body);
    let body = !cdata && strictXml ? decodeEntities(body0) : body0;
    if (lang === 'js-encoded' || body.includes('#@~^')) body = handleEncoded(body, where, indicators);
    if (body.trim().length === 0) continue;
    scripts.push({ code: body, kind: 'container', via: where, dialectHint: 'jscript' });
  }
  return { scripts, indicators };
}

/** .hta/.html: inline JS <script> blocks plus event-handler attributes. */
export function extractHtml(text: string, isHta: boolean): ContainerResult {
  const scripts: IngestedScript[] = [];
  const indicators: Indicator[] = [];
  const hint = isHta || /<hta:application\b/i.test(text) ? 'jscript' : 'browser';
  if (/<hta:application\b/i.test(text)) indicators.push({ id: 'hta-application', detail: 'document declares <HTA:APPLICATION>', severity: 'medium' });
  const kindName = hint === 'jscript' ? 'hta' : 'html';
  let n = 0;
  for (const blk of scriptBlocks(text)) {
    n++;
    const where = `${kindName} <script> #${n}`;
    const lang = classifyLang(attr(blk.attrs, 'language'), attr(blk.attrs, 'type'), true);
    const src = attr(blk.attrs, 'src');
    if (src !== undefined) {
      indicators.push({ id: 'external-script-src', detail: `${where}: src=${src.slice(0, 200)}`, severity: 'low' });
      if (blk.body.trim().length === 0) continue;
    }
    if (lang === 'vbs' || lang === 'vbs-encoded') {
      indicators.push({ id: 'vbscript-block', detail: `${where} (not analysed)`, severity: 'medium' });
      continue;
    }
    if (lang === 'other') continue; // templates, JSON data blocks, ...
    let body = blk.body;
    if (lang === 'js-encoded' || body.includes('#@~^')) body = handleEncoded(body, where, indicators);
    if (body.trim().length === 0) continue;
    scripts.push({ code: body, kind: 'container', via: where, dialectHint: hint });
  }
  // event-handler attributes (onload="...") outside <script> bodies
  const noScripts = text.replace(/<script\b[^>]*>[\s\S]*?<\/script\s*>/gi, '');
  const re = /<([a-z][\w:-]*)\b[^>]*?\s(on[a-z]+)\s*=\s*("([^"]*)"|'([^']*)')/gi;
  let m: RegExpExecArray | null;
  let h = 0;
  while ((m = re.exec(noScripts))) {
    let code = decodeEntities(m[4] ?? m[5] ?? '').replace(/^\s*(javascript|jscript):/i, '');
    if (code.trim().length < 8) continue;
    if (code.includes('#@~^')) code = handleEncoded(code, `<${m[1]} ${m[2]}>`, indicators);
    h++;
    scripts.push({ code, kind: 'container', via: `${kindName} <${m[1]!.toLowerCase()} ${m[2]!.toLowerCase()}> #${h}`, dialectHint: hint });
  }
  return { scripts, indicators };
}

/** Plain text with screnc blocks (.jse, or encoded blocks inside a .js). */
export function extractJse(text: string): ContainerResult {
  const indicators: Indicator[] = [];
  const code = handleEncoded(text, 'jse', indicators);
  return { scripts: [{ code, kind: 'container', via: 'jscript.encode', dialectHint: 'jscript' }], indicators };
}

const B64_RE = /^[A-Za-z0-9+/_-]+={0,2}$/;

/**
 * JSON: string values > 200 chars that parse as JS become scripts (`json key=<path>`). Long base64 values
 * are decoded; if the bytes are JS (or JS after XOR with a candidate key) they become scripts too.
 */
export function extractJson(value: unknown, candidateKeys: string[] | undefined): ContainerResult {
  const scripts: IngestedScript[] = [];
  const indicators: Indicator[] = [];
  const visit = (v: unknown, path: string, depth: number): void => {
    if (depth > 32) return;
    if (typeof v === 'string') {
      if (v.length <= 200) return;
      if (looksLikeJs(v)) {
        scripts.push({ code: v, kind: 'container', via: `json key=${path}` });
        return;
      }
      const compact = v.replace(/\s+/g, '');
      if (compact.length >= 256 && B64_RE.test(compact)) {
        const bytes = new Uint8Array(Buffer.from(compact, compact.includes('-') || compact.includes('_') ? 'base64url' : 'base64'));
        const dec = decodeText(bytes);
        if (!isBinaryText(dec.text) && looksLikeJs(dec.text)) {
          scripts.push({ code: dec.text, kind: 'container', via: `json key=${path} > base64` });
          return;
        }
        for (const cand of rankXorKeys(bytes, candidateKeys ?? [])) {
          const { key, decoded: xt } = cand;
          if (looksLikeJs(xt.text, { allowErrors: true })) {
            scripts.push({ code: xt.text, kind: 'decrypt', via: `json key=${path} > base64 > xor key=${key}` });
            indicators.push({ id: 'xor-transport', detail: `json key=${path}: base64 + XOR with candidate key`, severity: 'medium' });
            return;
          }
        }
        indicators.push({ id: 'json-encoded-blob', detail: `json key=${path}: ${compact.length} base64 chars not decodable to JS`, severity: 'low' });
      }
      return;
    }
    if (Array.isArray(v)) {
      v.forEach((x, i) => visit(x, `${path}[${i}]`, depth + 1));
      return;
    }
    if (v && typeof v === 'object') {
      for (const [k, x] of Object.entries(v as Record<string, unknown>)) visit(x, path ? `${path}.${k}` : k, depth + 1);
    }
  };
  visit(value, '', 0);
  return { scripts, indicators };
}
