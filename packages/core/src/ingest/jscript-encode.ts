// Windows Script Encoder (screnc.exe / JScript.Encode / VBScript.Encode) decoder and encoder.
//
// Block format: `#@~^` + 8-char length field (6 base64 chars + "==", little-endian uint32 = number of
// encoded chars) + payload + 8-char checksum field (sum of decoded char codes) + `^#~@`.
// Payload: chars < 0x80 are substituted through one of three tables, chosen by PICK[index % 64], where
// index counts decoded characters. Escapes `@&` `@#` `@!` `@*` `@$` stand for \n \r < > @ and also advance
// the index by one. Tables and the pick sequence were checked against two independent implementations
// (Wine dlls/jscript/decode.c and Didier Stevens' decode-vbe.py) and the published vector
// `#@~^DgAAAA==\ko$K6,JC\x7fV^GJqAQAAA==^#~@` -> `MsgBox "Hello"`.

const PICK = '0120121221210212021200122102122100212120200120210212001220012021';

// DECODE[t][i]: plain char for encoded byte (i === 0 ? 0x09 : i + 0x1f) under table t.
const DECODE: readonly (readonly number[])[] = [
  [0x57,0x2e,0x47,0x7a,0x56,0x42,0x6a,0x2f,0x26,0x49,0x41,0x34,0x32,0x5b,0x76,0x72,0x43,0x38,0x39,0x70,0x45,0x68,0x71,0x4f,0x09,0x62,0x44,0x23,0x75,0x4a,0x7e,0x4a,0x5e,0x40,0x77,0x4a,0x61,0x5d,0x22,0x4b,0x6f,0x4e,0x3b,0x4c,0x50,0x67,0x2a,0x7d,0x74,0x54,0x2b,0x2d,0x2c,0x30,0x6e,0x6b,0x66,0x35,0x25,0x21,0x64,0x4d,0x52,0x63,0x3f,0x7b,0x78,0x29,0x28,0x73,0x59,0x33,0x7f,0x6d,0x55,0x53,0x7c,0x3a,0x5f,0x65,0x46,0x58,0x31,0x69,0x6c,0x5a,0x48,0x27,0x5c,0x3d,0x24,0x79,0x37,0x60,0x51,0x20,0x36],
  [0x6e,0x2d,0x75,0x52,0x60,0x71,0x5e,0x49,0x5c,0x62,0x7d,0x29,0x36,0x20,0x7c,0x7a,0x7f,0x6b,0x63,0x33,0x2b,0x68,0x51,0x66,0x76,0x31,0x64,0x54,0x43,0x4c,0x3a,0x4c,0x7e,0x4c,0x45,0x2c,0x2a,0x74,0x27,0x37,0x44,0x79,0x59,0x2f,0x6f,0x26,0x72,0x6a,0x39,0x7b,0x3f,0x38,0x77,0x67,0x53,0x47,0x34,0x78,0x5d,0x30,0x23,0x5a,0x5b,0x6c,0x48,0x55,0x70,0x69,0x2e,0x4c,0x21,0x24,0x4e,0x50,0x09,0x56,0x73,0x35,0x61,0x4b,0x58,0x3b,0x57,0x22,0x6d,0x4d,0x25,0x28,0x46,0x4a,0x32,0x41,0x3d,0x5f,0x4f,0x42,0x65],
  [0x7b,0x32,0x30,0x21,0x29,0x5b,0x38,0x33,0x3d,0x58,0x3a,0x35,0x65,0x39,0x5c,0x56,0x73,0x66,0x4e,0x45,0x6b,0x62,0x59,0x78,0x5e,0x7d,0x4a,0x6d,0x71,0x41,0x60,0x41,0x53,0x40,0x42,0x27,0x48,0x72,0x75,0x31,0x37,0x4d,0x52,0x22,0x54,0x6a,0x47,0x64,0x2d,0x20,0x7f,0x2e,0x4c,0x5d,0x7e,0x6c,0x6f,0x79,0x74,0x43,0x26,0x76,0x25,0x24,0x2b,0x28,0x23,0x41,0x34,0x09,0x2a,0x44,0x3f,0x77,0x3b,0x55,0x69,0x61,0x63,0x50,0x67,0x51,0x49,0x4f,0x46,0x68,0x7c,0x36,0x70,0x6e,0x7a,0x2f,0x5f,0x4b,0x5a,0x2c,0x57],
];

function tableIndex(code: number): number {
  if (code === 9) return 0;
  if (code >= 0x20 && code < 0x80) return code - 0x1f;
  return -1;
}

// ENCODE[t][plain] = encoded char, built by inverting DECODE (the bytes < > @ never appear encoded).
const ENCODE: number[][] = [0, 1, 2].map((t) => {
  const inv = new Array<number>(128).fill(-1);
  for (let e = 0; e < 128; e++) {
    if (e === 0x3c || e === 0x3e || e === 0x40) continue;
    const ti = tableIndex(e);
    if (ti < 0) continue;
    const p = DECODE[t]![ti]!;
    if (inv[p] === -1) inv[p] = e;
  }
  return inv;
});

const ESCAPES: Record<string, string> = { '&': '\n', '#': '\r', '!': '<', '*': '>', $: '@' };

export interface EncodedBlock {
  start: number; // offset of '#@~^'
  end: number; // offset after '^#~@'
  decoded: string;
  checksumOk: boolean;
  declaredLength: number;
}

function decodeDword(s: string): number | null {
  if (!/^[A-Za-z0-9+/]{6}==$/.test(s)) return null;
  const b = Buffer.from(s, 'base64');
  if (b.length < 4) return null;
  return b.readUInt32LE(0);
}

function encodeDword(n: number): string {
  const b = Buffer.alloc(4);
  b.writeUInt32LE(n >>> 0, 0);
  return b.toString('base64'); // 8 chars incl. "=="
}

/** Decode one payload (the encoded chars between the length and checksum fields). */
export function decodePayload(payload: string): { text: string; sum: number } {
  let out = '';
  let sum = 0;
  let j = 0;
  for (let i = 0; i < payload.length; i++) {
    const ch = payload[i]!;
    const c = ch.charCodeAt(0);
    let plain: string;
    if (ch === '@' && i + 1 < payload.length && ESCAPES[payload[i + 1]!] !== undefined) {
      plain = ESCAPES[payload[++i]!]!;
      j++;
    } else if (c < 0x80) {
      const ti = tableIndex(c);
      plain = ti < 0 ? ch : String.fromCharCode(DECODE[Number(PICK[j % 64])]![ti]!);
      j++;
    } else {
      plain = ch; // non-ASCII passes through without advancing the index
    }
    sum = (sum + plain.charCodeAt(0)) >>> 0;
    out += plain;
  }
  return { text: out, sum };
}

/** Find and decode all `#@~^ ... ^#~@` blocks. Blocks are bounded by their length field (fallback: trailer). */
export function findEncodedBlocks(text: string): EncodedBlock[] {
  const blocks: EncodedBlock[] = [];
  let from = 0;
  for (;;) {
    const start = text.indexOf('#@~^', from);
    if (start < 0) break;
    const declared = decodeDword(text.slice(start + 4, start + 12));
    const payloadStart = start + 12;
    let payloadEnd = -1;
    let end = -1;
    let checksumField = '';
    if (declared !== null && payloadStart + declared + 12 <= text.length && text.slice(payloadStart + declared + 8, payloadStart + declared + 12) === '^#~@') {
      payloadEnd = payloadStart + declared;
      checksumField = text.slice(payloadEnd, payloadEnd + 8);
      end = payloadEnd + 12;
    } else {
      const trailer = text.indexOf('^#~@', payloadStart);
      if (trailer < 0 || trailer - 8 < payloadStart) {
        from = start + 4;
        continue;
      }
      payloadEnd = trailer - 8;
      checksumField = text.slice(payloadEnd, trailer);
      end = trailer + 4;
    }
    const { text: decoded, sum } = decodePayload(text.slice(payloadStart, payloadEnd));
    const csum = decodeDword(checksumField);
    blocks.push({ start, end, decoded, checksumOk: csum !== null && csum === sum, declaredLength: declared ?? -1 });
    from = end;
  }
  return blocks;
}

/** Replace every encoded block in `text` by its decoded content (text outside blocks unchanged). */
export function decodeJScriptEncode(text: string): { text: string; blocks: EncodedBlock[] } {
  const blocks = findEncodedBlocks(text);
  if (blocks.length === 0) return { text, blocks };
  let out = '';
  let pos = 0;
  for (const b of blocks) {
    out += text.slice(pos, b.start) + b.decoded;
    pos = b.end;
  }
  out += text.slice(pos);
  return { text: out, blocks };
}

/** Encode `plain` as one screnc block (used for tests / fixtures). */
export function encodeJScriptEncode(plain: string): string {
  let payload = '';
  let sum = 0;
  let j = 0;
  for (const ch of plain) {
    const c = ch.charCodeAt(0);
    if (ch.length > 1 || c >= 0x80) {
      payload += ch;
      for (let k = 0; k < ch.length; k++) sum = (sum + ch.charCodeAt(k)) >>> 0;
      continue;
    }
    sum = (sum + c) >>> 0;
    if (ch === '\n') payload += '@&';
    else if (ch === '\r') payload += '@#';
    else if (ch === '<') payload += '@!';
    else if (ch === '>') payload += '@*';
    else if (ch === '@') payload += '@$';
    else {
      const e = ENCODE[Number(PICK[j % 64])]![c]!;
      payload += e >= 0 ? String.fromCharCode(e) : ch;
    }
    j++;
  }
  return '#@~^' + encodeDword(payload.length) + payload + encodeDword(sum) + '^#~@';
}
