// Byte -> text decoding (BOM, BOM-less UTF-16, UTF-8, latin1) and text/binary classification.
import type { TextEncodingName } from '../types.ts';

export interface DecodedText {
  text: string;
  encoding: TextEncodingName;
  hadBom: boolean;
  /** True for UTF-16 without BOM (detected from the NUL pattern). */
  sniffedUtf16: boolean;
}

const utf8Fatal = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

export function decodeText(bytes: Uint8Array): DecodedText {
  const b0 = bytes[0] ?? -1;
  const b1 = bytes[1] ?? -1;
  const b2 = bytes[2] ?? -1;
  if (b0 === 0xef && b1 === 0xbb && b2 === 0xbf) {
    return { text: decodeUtf8Lenient(bytes.subarray(3)), encoding: 'utf-8', hadBom: true, sniffedUtf16: false };
  }
  if (b0 === 0xff && b1 === 0xfe) {
    return { text: decodeUtf16(bytes.subarray(2), true), encoding: 'utf-16le', hadBom: true, sniffedUtf16: false };
  }
  if (b0 === 0xfe && b1 === 0xff) {
    return { text: decodeUtf16(bytes.subarray(2), false), encoding: 'utf-16be', hadBom: true, sniffedUtf16: false };
  }
  const u16 = sniffUtf16(bytes);
  if (u16) {
    return { text: decodeUtf16(bytes, u16 === 'le'), encoding: u16 === 'le' ? 'utf-16le' : 'utf-16be', hadBom: false, sniffedUtf16: true };
  }
  try {
    return { text: utf8Fatal.decode(bytes), encoding: 'utf-8', hadBom: false, sniffedUtf16: false };
  } catch {
    return { text: Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString('latin1'), encoding: 'latin1', hadBom: false, sniffedUtf16: false };
  }
}

function decodeUtf8Lenient(bytes: Uint8Array): string {
  return new TextDecoder('utf-8', { ignoreBOM: true }).decode(bytes);
}

function decodeUtf16(bytes: Uint8Array, le: boolean): string {
  return new TextDecoder(le ? 'utf-16le' : 'utf-16be', { ignoreBOM: true }).decode(bytes);
}

/**
 * BOM-less UTF-16 detection: ASCII-heavy UTF-16LE text has NUL at (almost) every odd offset and almost
 * none at even offsets (mirrored for BE). Sampled over the first 64 KiB.
 */
export function sniffUtf16(bytes: Uint8Array): 'le' | 'be' | null {
  const n = Math.min(bytes.length, 65536) & ~1;
  if (n < 4) return null;
  let zeroOdd = 0;
  let zeroEven = 0;
  for (let i = 0; i < n; i += 2) {
    if (bytes[i] === 0) zeroEven++;
    if (bytes[i + 1] === 0) zeroOdd++;
  }
  const pairs = n / 2;
  if (zeroOdd / pairs > 0.4 && zeroEven / pairs < 0.05) return 'le';
  if (zeroEven / pairs > 0.4 && zeroOdd / pairs < 0.05) return 'be';
  return null;
}

/**
 * Share of "binary" code units in decoded text over the first 64 Ki chars: C0 controls other than
 * \t \n \v \f \r, U+FFFD replacement chars and (for latin1) C1 controls. Text/JS is ~0; XOR'd
 * printable text with a printable key is typically > 0.2.
 */
export function binaryRatio(text: string): number {
  const n = Math.min(text.length, 65536);
  if (n === 0) return 0;
  let bad = 0;
  for (let i = 0; i < n; i++) {
    const c = text.charCodeAt(i);
    if (c < 0x20) {
      if (c !== 9 && c !== 10 && c !== 11 && c !== 12 && c !== 13) bad++;
    } else if ((c >= 0x80 && c < 0xa0) || c === 0xfffd) {
      bad++;
    }
  }
  return bad / n;
}

export function isBinaryText(text: string): boolean {
  return binaryRatio(text) > 0.02;
}

export interface WhitespacePadding {
  leading: number;
  trailing: number;
  /** Horizontal whitespace runs of >= 100 chars inside the text (pushing code off-screen). */
  internalRuns: number;
  maxInternalRun: number;
}

const WS = (c: number): boolean =>
  c === 32 || c === 9 || c === 10 || c === 13 || c === 11 || c === 12 || c === 0xa0 || c === 0xfeff || c === 0x3000 || (c >= 0x2000 && c <= 0x200b);

/** Count leading/trailing whitespace and long internal horizontal-whitespace runs. Linear time. */
export function measurePadding(text: string): WhitespacePadding {
  let leading = 0;
  while (leading < text.length && WS(text.charCodeAt(leading))) leading++;
  let trailing = 0;
  if (leading < text.length) {
    while (trailing < text.length - leading && WS(text.charCodeAt(text.length - 1 - trailing))) trailing++;
  }
  let internalRuns = 0;
  let maxInternalRun = 0;
  let run = 0;
  const end = text.length - trailing;
  for (let i = leading; i < end; i++) {
    const c = text.charCodeAt(i);
    if (c === 32 || c === 9 || c === 0xa0 || c === 0x3000 || (c >= 0x2000 && c <= 0x200b)) {
      run++;
    } else {
      if (run >= 100) {
        internalRuns++;
        if (run > maxInternalRun) maxInternalRun = run;
      }
      run = 0;
    }
  }
  return { leading, trailing, internalRuns, maxInternalRun };
}

/** Indicator for whitespace padding, or null when the padding is unremarkable. */
export function paddingIndicator(text: string, where?: string): { id: string; detail: string; severity: 'low' | 'medium' } | null {
  const p = measurePadding(text);
  if (p.leading < 64 && p.trailing < 256 && p.internalRuns === 0) return null;
  const detail =
    `${where ? where + ': ' : ''}leading=${p.leading} trailing=${p.trailing} internalRuns=${p.internalRuns}` +
    (p.internalRuns ? ` (max ${p.maxInternalRun})` : '');
  return { id: 'whitespace-padding', detail, severity: p.leading >= 200 || p.internalRuns > 0 ? 'medium' : 'low' };
}
