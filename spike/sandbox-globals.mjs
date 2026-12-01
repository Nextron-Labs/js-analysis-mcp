// Safe, pure globals that real decoders expect but isolated-vm does not provide.
export const SANDBOX_GLOBALS = `
globalThis.atob = (s) => { const c = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"; let o = "", b = 0, n = 0;
  for (const ch of String(s).replace(/=+$/, "")) { const v = c.indexOf(ch); if (v < 0) continue; b = (b << 6) | v; n += 6; if (n >= 8) { n -= 8; o += String.fromCharCode((b >> n) & 255); } } return o; };
globalThis.btoa = (s) => { const c = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"; let o = ""; s = String(s);
  for (let i = 0; i < s.length; i += 3) { const a = s.charCodeAt(i), b = s.charCodeAt(i + 1), d = s.charCodeAt(i + 2);
    o += c[a >> 2] + c[((a & 3) << 4) | (b >> 4 || 0)] + (i + 1 < s.length ? c[((b & 15) << 2) | (d >> 6 || 0)] : "=") + (i + 2 < s.length ? c[d & 63] : "="); } return o; };
globalThis.TextDecoder = class { decode(b) { b = b || []; let o = "", i = 0; while (i < b.length) { const c = b[i++];
  if (c < 128) o += String.fromCharCode(c); else if (c < 224) o += String.fromCharCode(((c & 31) << 6) | (b[i++] & 63));
  else if (c < 240) o += String.fromCharCode(((c & 15) << 12) | ((b[i++] & 63) << 6) | (b[i++] & 63));
  else { let u = ((c & 7) << 18) | ((b[i++] & 63) << 12) | ((b[i++] & 63) << 6) | (b[i++] & 63); u -= 65536; o += String.fromCharCode(55296 + (u >> 10), 56320 + (u & 1023)); } } return o; } };
globalThis.TextEncoder = class { encode(s) { return new Uint8Array(unescape(encodeURIComponent(String(s))).split("").map((ch) => ch.charCodeAt(0))); } };
void 0;
`;
