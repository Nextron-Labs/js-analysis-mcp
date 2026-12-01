// Repeating-key XOR transport decryption and candidate-key ranking.
import { parseErrors } from '../triage/parse.ts';
import { decodeText, isBinaryText, type DecodedText } from './text.ts';

/** XOR `bytes` with the UTF-8 bytes of `key`, repeating the key. Returns a new buffer. */
export function xorBytes(bytes: Uint8Array, key: string): Uint8Array {
  const k = new TextEncoder().encode(key);
  const out = new Uint8Array(bytes.length);
  if (k.length === 0) {
    out.set(bytes);
    return out;
  }
  for (let i = 0; i < bytes.length; i++) out[i] = (bytes[i] ?? 0) ^ (k[i % k.length] ?? 0);
  return out;
}

export interface XorCandidate {
  key: string;
  decoded: DecodedText;
  parseErrors: number;
  /** JS keyword hits; a near-miss key (one wrong key byte) corrupts 1/keylen of all positions and loses hits. */
  keywordScore: number;
}

const KEYWORDS = /\b(?:function|var|let|const|return|this|new|if|else|for|while|typeof|require|try|catch|true|false|null|undefined)\b/g;

function keywordHits(text: string): number {
  let n = 0;
  KEYWORDS.lastIndex = 0;
  while (KEYWORDS.exec(text)) n++;
  return n;
}

/**
 * Decrypt with every key, drop results that are not text, and rank the rest best first: most JS keyword
 * hits, then fewest parse errors. Ranking all keys (instead of taking the first that parses) stops a
 * near-miss key, whose output is printable and often still parses, from winning over the right one.
 */
export function rankXorKeys(bytes: Uint8Array, keys: readonly string[]): XorCandidate[] {
  const out: XorCandidate[] = [];
  const seen = new Set<string>();
  for (const key of keys) {
    if (!key || seen.has(key)) continue;
    seen.add(key);
    const decoded = decodeText(xorBytes(bytes, key));
    if (isBinaryText(decoded.text)) continue;
    out.push({ key, decoded, parseErrors: parseErrors(decoded.text).length, keywordScore: keywordHits(decoded.text) });
  }
  return out.sort((a, b) => b.keywordScore - a.keywordScore || a.parseErrors - b.parseErrors);
}
