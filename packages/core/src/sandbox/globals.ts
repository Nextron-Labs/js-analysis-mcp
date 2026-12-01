// Safe, pure globals that real decoders expect but isolated-vm does not provide.
// This is JavaScript source evaluated INSIDE the isolate (never in the host). It defines atob, btoa, TextDecoder and
// TextEncoder as non-enumerable globals and ends with `void 0` so its completion value is always copyable.

export const SANDBOX_GLOBALS = String.raw`
(function () {
  'use strict';
  const fromCharCode = String.fromCharCode;
  const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  const B64_INDEX = Object.create(null);
  for (let i = 0; i < 64; i++) B64_INDEX[B64[i]] = i;

  function invalidChar(msg) {
    const e = new Error(msg);
    e.name = 'InvalidCharacterError';
    return e;
  }

  // Join char codes in chunks (String.fromCharCode.apply has an argument-count limit).
  function codesToString(codes, n) {
    let out = '';
    for (let i = 0; i < n; i += 8192) out += fromCharCode.apply(null, codes.slice(i, Math.min(n, i + 8192)));
    return out;
  }

  // WHATWG forgiving-base64 decode.
  function atob(data) {
    if (arguments.length < 1) throw new TypeError("Failed to execute 'atob': 1 argument required");
    let s = String(data).replace(/[\t\n\f\r ]+/g, '');
    if (s.length % 4 === 0) s = s.replace(/={1,2}$/, '');
    if (s.length % 4 === 1 || /[^A-Za-z0-9+/]/.test(s)) throw invalidChar('The string to be decoded is not correctly encoded.');
    const out = [];
    let buf = 0, bits = 0, n = 0;
    for (let i = 0; i < s.length; i++) {
      buf = (buf << 6) | B64_INDEX[s[i]];
      bits += 6;
      if (bits >= 8) { bits -= 8; out[n++] = (buf >> bits) & 255; }
    }
    return codesToString(out, n);
  }

  function btoa(data) {
    if (arguments.length < 1) throw new TypeError("Failed to execute 'btoa': 1 argument required");
    const s = String(data);
    let o = '';
    for (let i = 0; i < s.length; i += 3) {
      const a = s.charCodeAt(i), b = i + 1 < s.length ? s.charCodeAt(i + 1) : 0, c = i + 2 < s.length ? s.charCodeAt(i + 2) : 0;
      if (a > 255 || b > 255 || c > 255) throw invalidChar('The string to be encoded contains characters outside of the Latin1 range.');
      o += B64[a >> 2] + B64[((a & 3) << 4) | (b >> 4)] +
        (i + 1 < s.length ? B64[((b & 15) << 2) | (c >> 6)] : '=') +
        (i + 2 < s.length ? B64[c & 63] : '=');
    }
    return o;
  }

  const LABELS = Object.create(null);
  for (const l of ['utf-8', 'utf8', 'unicode-1-1-utf-8']) LABELS[l] = 'utf-8';
  for (const l of ['utf-16le', 'utf-16', 'ucs-2', 'unicode', 'csunicode', 'iso-10646-ucs-2', 'unicodefeff']) LABELS[l] = 'utf-16le';
  // latin1 family: WHATWG maps all of these to windows-1252; we decode them as plain latin1 (byte -> U+00XX).
  for (const l of ['latin1', 'iso-8859-1', 'iso8859-1', 'iso_8859-1', 'iso88591', 'l1', 'windows-1252', 'cp1252',
    'x-cp1252', 'ascii', 'us-ascii', 'cp819', 'ibm819', 'iso-ir-100', 'csisolatin1', 'ansi_x3.4-1968']) LABELS[l] = 'windows-1252';

  function toBytes(input) {
    if (input === undefined || input === null) return new Uint8Array(0);
    if (input instanceof ArrayBuffer) return new Uint8Array(input);
    if (ArrayBuffer.isView(input)) return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
    if (Array.isArray(input) || (typeof input === 'object' && typeof input.length === 'number')) {
      const n = input.length >>> 0;
      const u = new Uint8Array(n);
      for (let i = 0; i < n; i++) u[i] = Number(input[i]) & 255;
      return u;
    }
    throw new TypeError("The \"input\" argument must be an instance of ArrayBuffer or ArrayBufferView");
  }

  function decodeUtf8(b, fatal, ignoreBOM) {
    const out = [];
    let n = 0, i = 0;
    const len = b.length;
    if (!ignoreBOM && len >= 3 && b[0] === 0xef && b[1] === 0xbb && b[2] === 0xbf) i = 3;
    const bad = () => { if (fatal) throw new TypeError('The encoded data was not valid for encoding utf-8'); out[n++] = 0xfffd; };
    while (i < len) {
      const c = b[i];
      if (c < 0x80) { out[n++] = c; i++; continue; }
      let need, cp, lower = 0x80, upper = 0xbf;
      if (c >= 0xc2 && c <= 0xdf) { need = 1; cp = c & 0x1f; }
      else if (c >= 0xe0 && c <= 0xef) { need = 2; cp = c & 0x0f; if (c === 0xe0) lower = 0xa0; if (c === 0xed) upper = 0x9f; }
      else if (c >= 0xf0 && c <= 0xf4) { need = 3; cp = c & 0x07; if (c === 0xf0) lower = 0x90; if (c === 0xf4) upper = 0x8f; }
      else { bad(); i++; continue; }
      let j = 1, ok = true;
      for (; j <= need; j++) {
        const d = b[i + j];
        if (i + j >= len || d < lower || d > upper) { ok = false; break; }
        lower = 0x80; upper = 0xbf;
        cp = (cp << 6) | (d & 0x3f);
      }
      if (!ok) { bad(); i += j; continue; }
      i += need + 1;
      if (cp > 0xffff) { cp -= 0x10000; out[n++] = 0xd800 + (cp >> 10); out[n++] = 0xdc00 + (cp & 0x3ff); }
      else out[n++] = cp;
    }
    return codesToString(out, n);
  }

  function decodeUtf16le(b, fatal, ignoreBOM) {
    const out = [];
    let n = 0, i = 0;
    if (!ignoreBOM && b.length >= 2 && b[0] === 0xff && b[1] === 0xfe) i = 2;
    for (; i + 1 < b.length; i += 2) out[n++] = b[i] | (b[i + 1] << 8);
    if (i < b.length) {
      if (fatal) throw new TypeError('The encoded data was not valid for encoding utf-16le');
      out[n++] = 0xfffd;
    }
    return codesToString(out, n);
  }

  function decodeLatin1(b) {
    let out = '';
    for (let i = 0; i < b.length; i += 8192) out += fromCharCode.apply(null, Array.prototype.slice.call(b.subarray(i, i + 8192)));
    return out;
  }

  class TextDecoder {
    #enc; #fatal; #ignoreBOM;
    constructor(label, options) {
      const raw = label === undefined ? 'utf-8' : String(label);
      const enc = LABELS[raw.trim().toLowerCase()];
      if (!enc) throw new RangeError('The "' + raw + '" encoding is not supported');
      this.#enc = enc;
      this.#fatal = !!(options && options.fatal);
      this.#ignoreBOM = !!(options && options.ignoreBOM);
    }
    get encoding() { return this.#enc; }
    get fatal() { return this.#fatal; }
    get ignoreBOM() { return this.#ignoreBOM; }
    decode(input) {
      const b = toBytes(input);
      if (this.#enc === 'utf-8') return decodeUtf8(b, this.#fatal, this.#ignoreBOM);
      if (this.#enc === 'utf-16le') return decodeUtf16le(b, this.#fatal, this.#ignoreBOM);
      return decodeLatin1(b);
    }
  }

  function encodeUtf8(s) {
    const out = [];
    let n = 0;
    for (let i = 0; i < s.length; i++) {
      let c = s.charCodeAt(i);
      if (c >= 0xd800 && c <= 0xdbff && i + 1 < s.length) {
        const d = s.charCodeAt(i + 1);
        if (d >= 0xdc00 && d <= 0xdfff) { c = 0x10000 + ((c - 0xd800) << 10) + (d - 0xdc00); i++; }
      }
      if (c >= 0xd800 && c <= 0xdfff) c = 0xfffd; // lone surrogate
      if (c < 0x80) out[n++] = c;
      else if (c < 0x800) { out[n++] = 0xc0 | (c >> 6); out[n++] = 0x80 | (c & 63); }
      else if (c < 0x10000) { out[n++] = 0xe0 | (c >> 12); out[n++] = 0x80 | ((c >> 6) & 63); out[n++] = 0x80 | (c & 63); }
      else { out[n++] = 0xf0 | (c >> 18); out[n++] = 0x80 | ((c >> 12) & 63); out[n++] = 0x80 | ((c >> 6) & 63); out[n++] = 0x80 | (c & 63); }
    }
    return Uint8Array.from(out);
  }

  class TextEncoder {
    get encoding() { return 'utf-8'; }
    encode(input) { return encodeUtf8(input === undefined ? '' : String(input)); }
    encodeInto(input, dest) {
      const bytes = encodeUtf8(String(input));
      const n = Math.min(bytes.length, dest.length);
      dest.set(bytes.subarray(0, n));
      return { read: String(input).length, written: n }; // approximation: read is exact only when everything fit
    }
  }

  const define = (name, value) => Object.defineProperty(globalThis, name, { value, writable: true, configurable: true, enumerable: false });
  define('atob', atob);
  define('btoa', btoa);
  define('TextDecoder', TextDecoder);
  define('TextEncoder', TextEncoder);
})();
void 0;
`;
