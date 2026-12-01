// Minimal in-memory tar reader (ustar, PAX 'x' path records, GNU 'L' long names). Regular files only.
// Nothing is written to disk.

export interface TarEntry {
  path: string;
  data: Uint8Array;
}

export interface TarLimits {
  maxFiles: number;
  maxTotalBytes: number;
  /** Optional filter on the (already normalised) path; entries failing it are skipped without counting. */
  accept?: (path: string) => boolean;
}

function cstr(b: Uint8Array, off: number, len: number): string {
  let end = off;
  while (end < off + len && b[end] !== 0) end++;
  return Buffer.from(b.buffer, b.byteOffset + off, end - off).toString('utf8');
}

function num(b: Uint8Array, off: number, len: number): number {
  if (((b[off] ?? 0) & 0x80) !== 0) {
    // GNU base-256
    let v = 0;
    for (let i = off + 1; i < off + len; i++) v = v * 256 + (b[i] ?? 0);
    return v;
  }
  const s = cstr(b, off, len).trim();
  return s ? parseInt(s, 8) || 0 : 0;
}

function parsePax(data: Uint8Array): Record<string, string> {
  const out: Record<string, string> = {};
  const s = Buffer.from(data.buffer, data.byteOffset, data.byteLength).toString('utf8');
  let pos = 0;
  while (pos < s.length) {
    const sp = s.indexOf(' ', pos);
    if (sp < 0) break;
    const len = parseInt(s.slice(pos, sp), 10);
    if (!Number.isFinite(len) || len <= 0) break;
    const rec = s.slice(sp + 1, pos + len - 1);
    const eq = rec.indexOf('=');
    if (eq > 0) out[rec.slice(0, eq)] = rec.slice(eq + 1);
    pos += len;
  }
  return out;
}

/** Normalise an archive path: forward slashes, no leading './' or '/', reject '..'. */
export function normaliseArchivePath(p: string): string | null {
  const parts: string[] = [];
  for (const seg of p.replace(/\\/g, '/').split('/')) {
    if (seg === '' || seg === '.') continue;
    if (seg === '..') return null;
    parts.push(seg);
  }
  return parts.length ? parts.join('/') : null;
}

export function readTar(buf: Uint8Array, limits: TarLimits): { entries: TarEntry[]; truncated: boolean; skipped: number } {
  const entries: TarEntry[] = [];
  let off = 0;
  let longName: string | null = null;
  let paxPath: string | null = null;
  let total = 0;
  let truncated = false;
  let skipped = 0;
  while (off + 512 <= buf.length) {
    const hdr = buf.subarray(off, off + 512);
    if (hdr.every((x) => x === 0)) break;
    const size = num(hdr, 124, 12);
    const type = String.fromCharCode(hdr[156] ?? 0);
    const dataStart = off + 512;
    const dataEnd = dataStart + size;
    if (dataEnd > buf.length) {
      truncated = true;
      break;
    }
    const data = buf.subarray(dataStart, dataEnd);
    off = dataStart + Math.ceil(size / 512) * 512;
    if (type === 'L') {
      longName = cstr(data, 0, data.length);
      continue;
    }
    if (type === 'x') {
      paxPath = parsePax(data)['path'] ?? null;
      continue;
    }
    if (type === 'g') continue;
    let name = cstr(hdr, 0, 100);
    const magic = cstr(hdr, 257, 6);
    if (magic.startsWith('ustar')) {
      const prefix = cstr(hdr, 345, 155);
      if (prefix) name = `${prefix}/${name}`;
    }
    if (longName !== null) name = longName;
    if (paxPath !== null) name = paxPath;
    longName = null;
    paxPath = null;
    if (type !== '0' && type !== '\0' && type !== '7') {
      skipped++;
      continue; // dirs, links, devices
    }
    const path = normaliseArchivePath(name);
    if (path === null) {
      skipped++;
      continue;
    }
    if (limits.accept && !limits.accept(path)) continue;
    if (entries.length >= limits.maxFiles || total + size > limits.maxTotalBytes) {
      truncated = true;
      continue;
    }
    total += size;
    entries.push({ path, data });
  }
  return { entries, truncated, skipped };
}
