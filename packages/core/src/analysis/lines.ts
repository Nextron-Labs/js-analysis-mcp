// Line index for UTF-16 offsets (oxc-parser gives offsets only, no `loc`).
import type { SourcePos } from '../types.ts';

export class LineIndex {
  /** Offsets where each line starts (line 1 starts at 0). Line breaks: \n, \r\n, \r, U+2028, U+2029. */
  readonly starts: number[];
  readonly length: number;

  constructor(code: string) {
    const starts = [0];
    for (let i = 0; i < code.length; i++) {
      const c = code.charCodeAt(i);
      if (c === 10 || c === 0x2028 || c === 0x2029) starts.push(i + 1);
      else if (c === 13) {
        if (code.charCodeAt(i + 1) === 10) i++;
        starts.push(i + 1);
      }
    }
    this.starts = starts;
    this.length = code.length;
  }

  get lineCount(): number {
    return this.starts.length;
  }

  /** 1-based line containing `offset` (clamped to the code range). */
  lineOf(offset: number): number {
    const s = this.starts;
    const off = Math.max(0, Math.min(offset, this.length));
    let lo = 0;
    let hi = s.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >>> 1;
      if (s[mid]! <= off) lo = mid;
      else hi = mid - 1;
    }
    return lo + 1;
  }

  pos(offset: number): SourcePos {
    const off = Math.max(0, Math.min(offset, this.length));
    const line = this.lineOf(off);
    return { line, column: off - this.starts[line - 1]! + 1, offset: off };
  }

  /** [start, end) offsets of a 1-based line, without the line terminator. */
  lineRange(line: number, code: string): [number, number] {
    const start = this.starts[line - 1] ?? this.length;
    let end = this.starts[line] ?? this.length;
    while (end > start) {
      const c = code.charCodeAt(end - 1);
      if (c === 10 || c === 13 || c === 0x2028 || c === 0x2029) end--;
      else break;
    }
    return [start, end];
  }
}
