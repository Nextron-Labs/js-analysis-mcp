// IOC classification of strings (literals, folded chains, comments, raw text). Pure string functions.
import { createHash } from 'node:crypto';
import type { IocType } from '../types.ts';
import { SENTINEL } from './fold.ts';
import { FILE_EXT_TLDS, STRONG_TLDS, TLDS } from './tld.ts';

export interface Found {
  type: IocType;
  value: string;
  note?: string;
  /** Offset of the match inside the scanned text (free-text scans only). */
  index?: number;
}

/** Where a string came from; controls which (noisier) classifiers run. */
export interface StringCtx {
  /** String sits in a network context (URL constructor, request/fetch/open args, path/url property, base-url `+`). */
  network?: boolean;
  /** String is the argument of ActiveXObject / CreateObject / GetObject. */
  progid?: boolean;
  /** 'literal': a whole string value; 'text': free text (comments, raw text) where only anchored patterns run. */
  kind: 'literal' | 'text';
}

const MAX_VALUE = 4096;
/** RFC 2606/6761 names: accepted only inside scheme URLs (test fixtures, documentation). */
const RESERVED_TLDS = new Set(['test', 'example', 'invalid', 'localhost', 'local']);
const REAL_FILE_EXT = new Set('py sh md rs pl js ts zip mov cs cfg ps pm st sc ml mk bz sx'.split(' '));
const JS_WORDS = new Set(
  'this self window document module exports require process global globalthis prototype constructor length console navigator location history screen object array string number math json date regexp promise symbol reflect proxy buffer fs os path util url http https net child_process crypto stream events zlib vm dns tls assert e t n r i o a s c u l d f h p m g v y b w x k z q j res req err ctx app el val obj opts options config params args data item node props state style window_ jquery angular react vue'.split(
    ' ',
  ),
);

const URL_RE = /\b(?:https?|wss?|ftp):\/\/[^\s"'<>`\\{}|^\u0001]+/gi;
const EMAIL_RE = /(?<![\w.%+-])[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}(?![\w-])/g;
const IPV4_RE = /(?<![\w.\/:-])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\w-]|\.\d)/g;
const ETH_RE = /(?<![0-9A-Za-z])0x[0-9a-fA-F]{40}(?![0-9A-Za-z])/g;
const BTC_BECH32_RE = /(?<![0-9A-Za-z])bc1[ac-hj-np-z02-9]{11,71}(?![0-9A-Za-z])/g;
const BTC_LEGACY_RE = /(?<![0-9A-Za-z])[13][1-9A-HJ-NP-Za-km-z]{25,34}(?![0-9A-Za-z])/g;
const REG_RE = /\b(?:HKEY_(?:LOCAL_MACHINE|CURRENT_USER|CLASSES_ROOT|USERS|CURRENT_CONFIG)|HKLM|HKCU|HKCR|HKU|HKCC)(?::)?\\[^"'\n\r\u0001]*/g;
const ENV_RE = /%[A-Za-z_][A-Za-z0-9_()]{1,40}%|\$env:[A-Za-z_]\w{0,40}/gi;
const KNOWN_ENV = new Set(
  'appdata localappdata temp tmp userprofile programdata programfiles programfiles(x86) programw6432 commonprogramfiles systemroot systemdrive windir comspec public homedrive homepath username userdomain computername allusersprofile path pathext processor_architecture onedrive'.split(' '),
);
/** %VAR% / $env:VAR that look like real environment variables (known name or ALL_CAPS), not random obfuscator text. */
function isEnvVar(m: string): boolean {
  const name = m.startsWith('%') ? m.slice(1, -1) : m.slice(5);
  return KNOWN_ENV.has(name.toLowerCase()) || /^[A-Z][A-Z0-9_]{2,39}$/.test(name);
}
const HOST_TOKEN_RE = /(?<![\w.@\/-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}(?![\w-]|\.[a-z0-9])/g;
const HOSTNAME_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$/;
const IPV6_RE = /^(?:(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}|(?:[0-9a-f]{1,4}:){1,6}(?::[0-9a-f]{1,4}){1,6}|(?:[0-9a-f]{1,4}:){1,7}:|::(?:[0-9a-f]{1,4}:){0,5}[0-9a-f]{1,4})$/i;

const CMD_RE =
  /\b(?:cmd(?:\.exe)?\s+\/[ckr]\b|powershell(?:\.exe)?(?:\s|$)|pwsh(?:\.exe)?\s|mshta(?:\.exe)?\s|rundll32(?:\.exe)?\s|regsvr32(?:\.exe)?\s|certutil(?:\.exe)?\s+-|bitsadmin(?:\.exe)?\s|[wc]script(?:\.exe)?\s+(?:\/\/|"|\S+\.(?:js|jse|vbs|vbe|wsf))|schtasks(?:\.exe)?\s|reg(?:\.exe)?\s+(?:add|delete|query)\s|curl(?:\.exe)?\s+(?:-|https?:)|wget\s+(?:-|https?:)|node(?:\.exe)?\s+-e\b|python[0-9.]*(?:\.exe)?\s+-c\b|(?:ba)?sh\s+-c\s|chmod\s+\+x|nohup\s|taskkill(?:\.exe)?\s|vssadmin(?:\.exe)?\s|wmic(?:\.exe)?\s|net\s+user\s|whoami\b|osascript\s|launchctl\s|crontab\s|start\s+""|Invoke-WebRequest|Invoke-Expression|IEX\s*\(|-EncodedCommand\b|-enc\s+[A-Za-z0-9+/=]{16})/i;
const LOLBIN_RE = /^(?:cmd|powershell|pwsh|mshta|rundll32|regsvr32|certutil|bitsadmin|wscript|cscript|schtasks|wmic|msiexec|installutil|regasm|regsvcs|cmstp|forfiles)(?:\.exe)?$/i;
const UA_RE = /^(?:Mozilla\/\d\.\d\s*\(|(?:curl|Wget|python-requests|python-urllib|okhttp|Go-http-client|node-fetch|axios|undici)\/\d)/i;
const PROGID_RE =
  /^(?:WScript\.(?:Shell|Network)|Scripting\.(?:FileSystemObject|Dictionary)|MSXML2\.[\w.]+|Microsoft\.(?:XMLHTTP|XMLDOM)|ADODB\.(?:Stream|Connection|Recordset)|Shell\.Application|Schedule\.Service|WinHttp\.WinHttpRequest(?:\.5\.1)?|WbemScripting\.SWbemLocator|InternetExplorer\.Application|(?:Outlook|Excel|Word|PowerPoint)\.Application|CDO\.Message|Msxml2\.DOMDocument[\w.]*|winmgmts:.*)$/i;
const SENSITIVE_RE =
  /(?:^|[\\/])(?:\.npmrc|\.ssh|\.aws|\.gnupg|\.kube|\.docker|\.git-credentials|\.bash_history|\.zsh_history|\.netrc|\.pgpass|id_rsa|id_ed25519|known_hosts|Login Data|Local State|Cookies|Web Data|Local Extension Settings|IndexedDB|Keychains|keychain-db|\.config[\\/]solana|\.electrum|\.exodus|Exodus|Ethereum[\\/]keystore|wallet\.dat|Startup|Start Menu)(?:[\\/]|$)/i;
const POSIX_ROOT_RE = /^\/(?:tmp|etc|usr|home|var|opt|dev|proc|bin|sbin|root|private|Users|Library|Applications|System|Volumes|mnt|srv)(?:\/|$)/;
const PATH_SEG = '[A-Za-z0-9$_.~%@+=,!-]';
// each repetition starts with '/', so matching is linear (no nested-quantifier backtracking)
const URL_PATH_RE = new RegExp(`^(?::(\\d{1,5}))?((?:\\/${PATH_SEG}+)+\\/?)(?:[?#]\\S*)?$`);
const URL_PATH_IN_PARTIAL_RE = new RegExp(`(?:\\u0001|^)(?::\\d{1,5})?((?:\\/${PATH_SEG}+)+\\/?)(?=$|[?#\\u0001\\s"'])`, 'g');

function clip(v: string): string {
  return v.length > MAX_VALUE ? v.slice(0, MAX_VALUE) : v;
}

export function isValidHostname(h: string, mode: 'url' | 'bare' | 'text'): boolean {
  if (h.length > 253 || !HOSTNAME_RE.test(h)) return false;
  const labels = h.split('.');
  const tld = labels[labels.length - 1]!;
  if (mode === 'url') return TLDS.has(tld) || RESERVED_TLDS.has(tld);
  if (!TLDS.has(tld)) return false;
  if (labels.some((l) => JS_WORDS.has(l))) return false;
  if (FILE_EXT_TLDS.has(tld) && (labels.length < 3 || REAL_FILE_EXT.has(tld))) return false;
  if (mode === 'text' && !STRONG_TLDS.has(tld) && labels.length < 3) return false;
  if (labels.length === 2 && labels[0]!.length < 2) return false;
  return true;
}

function ipv4Note(ip: string): string | undefined {
  const [a, b] = ip.split('.').map(Number) as [number, number];
  if (ip === '0.0.0.0') return 'unspecified';
  if (a === 127) return 'loopback';
  if (a === 10 || (a === 172 && b >= 16 && b < 32) || (a === 192 && b === 168) || (a === 169 && b === 254)) return 'private';
  if (a >= 224 || a === 0) return 'reserved';
  return undefined;
}

const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
/** Base58Check validation of a legacy BTC address (25 bytes, double-SHA256 checksum). */
export function isBtcLegacy(s: string): boolean {
  let n = 0n;
  for (const ch of s) {
    const i = B58.indexOf(ch);
    if (i < 0) return false;
    n = n * 58n + BigInt(i);
  }
  let hex = n.toString(16);
  if (hex.length % 2) hex = '0' + hex;
  let lead = 0;
  while (s[lead] === '1') lead++;
  const bytes = Buffer.concat([Buffer.alloc(lead), Buffer.from(hex, 'hex')]);
  if (bytes.length !== 25) return false;
  const sum = createHash('sha256').update(createHash('sha256').update(bytes.subarray(0, 21)).digest()).digest();
  return sum.subarray(0, 4).equals(bytes.subarray(21));
}

function parseUrlHost(u: string): { host: string; port?: string; path: string } | undefined {
  const m = /^[a-z]+:\/\/(?:[^@\/?#]*@)?(\[[0-9a-f:.]+\]|[^:\/?#]+)(?::(\d{1,5}))?([^?#]*)/i.exec(u);
  if (!m) return undefined;
  return { host: m[1]!.toLowerCase(), port: m[2], path: m[3] ?? '' };
}

/** Patterns that are safe to run on any text (anchored, low false-positive). */
export function scanText(text: string, out: Found[], opts: { bareDomains?: boolean } = {}): void {
  if (text.length < 6) return;
  if (text.includes('://')) {
    for (const m of text.matchAll(URL_RE)) {
      const raw = m[0].replace(/[.,;:)\]'"!?]+$/, '');
      const u = parseUrlHost(raw);
      if (!u) continue;
      const host = u.host.replace(/^\[|\]$/g, '');
      let hostOk = false;
      if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) {
        if (host.split('.').every((o) => Number(o) <= 255)) {
          hostOk = true;
          out.push({ type: 'ipv4', value: host, note: ipv4Note(host), index: m.index });
        }
      } else if (host.includes(':') && IPV6_RE.test(host)) {
        hostOk = true;
        out.push({ type: 'ipv6', value: host, index: m.index });
      } else if (host === 'localhost') {
        hostOk = true;
      } else if (isValidHostname(host, 'url')) {
        hostOk = true;
        out.push({ type: 'domain', value: host, index: m.index });
      }
      if (hostOk) out.push({ type: 'url', value: clip(raw), index: m.index });
    }
  }
  if (text.includes('@')) {
    for (const m of text.matchAll(EMAIL_RE)) {
      const dom = m[0].slice(m[0].indexOf('@') + 1).toLowerCase();
      if (isValidHostname(dom, 'url') && !/\.(png|jpe?g|gif|svg|webp)$/i.test(dom)) out.push({ type: 'email', value: m[0], index: m.index });
    }
  }
  if (/\d\.\d/.test(text)) {
    for (const m of text.matchAll(IPV4_RE)) {
      const before = text.slice(Math.max(0, m.index - 8), m.index);
      if (/(?:version|ver|v)[\s=:]*$/i.test(before)) continue;
      out.push({ type: 'ipv4', value: m[0], note: ipv4Note(m[0]), index: m.index });
    }
  }
  if (text.includes('0x')) for (const m of text.matchAll(ETH_RE)) out.push({ type: 'eth-address', value: m[0].toLowerCase(), index: m.index });
  if (text.includes('bc1')) for (const m of text.matchAll(BTC_BECH32_RE)) out.push({ type: 'btc-address', value: m[0], index: m.index });
  if (/[13]/.test(text)) {
    for (const m of text.matchAll(BTC_LEGACY_RE)) {
      if (/\d/.test(m[0]) && /[A-Z]/.test(m[0]) && /[a-z]/.test(m[0]) && isBtcLegacy(m[0])) out.push({ type: 'btc-address', value: m[0], index: m.index });
    }
  }
  if (/HK/.test(text)) for (const m of text.matchAll(REG_RE)) out.push({ type: 'registry-key', value: clip(m[0].replace(/[\s,;]+$/, '')), index: m.index });
  if (/%|\$env:/i.test(text)) for (const m of text.matchAll(ENV_RE)) if (isEnvVar(m[0])) out.push({ type: 'env-var', value: m[0], index: m.index });
  if (opts.bareDomains) {
    for (const m of text.matchAll(HOST_TOKEN_RE)) {
      if (m[0] === text) continue; // whole-string hostnames are handled by classifyString
      if (isValidHostname(m[0], 'text')) out.push({ type: 'domain', value: m[0], index: m.index });
    }
  }
}

/** Classify a whole string value (string literal, folded chain, template quasi). */
export function classifyString(s: string, ctx: StringCtx, out: Found[]): void {
  if (!s) return;
  const t = s.trim();
  if (ctx.kind === 'literal' && t.length >= 2 && t.length < 4 && ctx.network) {
    const up = URL_PATH_RE.exec(t);
    if (up && !t.startsWith('//')) out.push({ type: 'url-path', value: up[2]! });
    return;
  }
  if (ctx.kind === 'literal' && t.length >= 4) {
    const lower = t.toLowerCase();
    if (ctx.network && HOSTNAME_RE.test(t) && RESERVED_TLDS.has(t.slice(t.lastIndexOf('.') + 1))) out.push({ type: 'domain', value: t });
    // bare hostname / ip / ipv6 as the whole value
    if (HOSTNAME_RE.test(lower) && t === lower && isValidHostname(t, 'bare')) out.push({ type: 'domain', value: t });
    else if (t.includes(':') && t.length <= 45 && IPV6_RE.test(t) && (t.match(/:/g)?.length ?? 0) >= 2 && /[0-9a-f]{3}/i.test(t) && !/^\d+(:\d+)+$/.test(t)) {
      out.push({ type: 'ipv6', value: lower });
    }
    // url path (network context or :port prefix)
    const up = URL_PATH_RE.exec(t);
    if (up && !t.startsWith('//') && t.length <= 300 && (ctx.network || up[1] !== undefined) && !/^\/[*\/]/.test(t)) {
      out.push({ type: 'url-path', value: up[2]! });
    }
    if (UA_RE.test(t)) out.push({ type: 'user-agent', value: clip(t) });
    if (PROGID_RE.test(t) || (ctx.progid && /^[A-Za-z][\w]*\.[\w.]+$|^winmgmts:/i.test(t))) out.push({ type: 'progid', value: t });
    if (CMD_RE.test(t)) out.push({ type: 'command-line', value: clip(t) });
    else if (LOLBIN_RE.test(t)) out.push({ type: 'command-line', value: t, note: 'executable' });
    classifyPath(t, ctx, out, up !== null);
    // blobs
    if (t.length >= 80 && t.length % 4 === 0 && /^[A-Za-z0-9+/]+={0,2}$/.test(t) && /[A-Z]/.test(t) && /[a-z]/.test(t) && /\d/.test(t)) {
      out.push({ type: 'base64-blob', value: clip(t), note: `length=${t.length}` });
    } else if (t.length >= 64 && t.length % 2 === 0 && /^(?:0x)?[0-9a-fA-F]+$/.test(t) && /[a-fA-F]/.test(t) && /\d/.test(t)) {
      out.push({ type: 'hex-blob', value: clip(t), note: `length=${t.length}` });
    }
  }
  scanText(s, out, { bareDomains: s.length < 2000 && /\s|[=,;]/.test(s) });
}

function classifyPath(t: string, ctx: StringCtx, out: Found[], isUrlPathShape: boolean): void {
  if (t.length > 1024 || /\n/.test(t)) return;
  let note: string | undefined;
  if (/^[A-Za-z]:[\\/]/.test(t) || /^\\\\[\w.$-]+\\/.test(t)) note = 'windows';
  else if (/^%[A-Za-z_]\w*%[\\/]./.test(t)) note = 'windows-env';
  else if (/^~[\\/]/.test(t)) note = 'home';
  else if (/^\\[\w.$ -]+(?:\\[\w.$ -]+)*\.[A-Za-z0-9]{1,5}$/.test(t)) note = 'windows-relative';
  else if (POSIX_ROOT_RE.test(t) && !ctx.network && /^\/[^\s]*$/.test(t)) note = 'posix';
  else if (/^\/\.[\w.-]+/.test(t) && !ctx.network) note = 'home-relative';
  if ((/[\\/]/.test(t) || t.startsWith('.')) && SENSITIVE_RE.test(t) && !(ctx.network && isUrlPathShape)) note = note ? `${note},sensitive` : 'sensitive';
  if (note) out.push({ type: 'file-path', value: t, note });
}

/** url-paths from a partially folded `+` chain / template ('http://' + ip + ':443/0x/cls', base + '/$/boot'). */
export function urlPathsFromPartial(p: string, network: boolean, out: Found[]): void {
  if (!p.includes('/')) return;
  const schemeHost = /^[a-z]+:\/\/\u0001/i.test(p);
  if (!network && !schemeHost && !/\u0001:\d{1,5}\//.test(p)) return;
  for (const m of p.matchAll(URL_PATH_IN_PARTIAL_RE)) {
    const path = m[1]!;
    // the regex only matches right after an unknown host/base (sentinel), a :port after it, or at the start
    if (path.length < 2 || path.startsWith('//')) continue;
    if (!m[0].startsWith(SENTINEL) && !network) continue;
    out.push({ type: 'url-path', value: path });
  }
}
