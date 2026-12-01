// esquery selectors over a layer's oxc AST (for agents exploring a sample). Static only.
import esquery from 'esquery';
import { visitorKeys } from 'oxc-parser';
import { LineIndex } from './lines.ts';
import { parseCode } from './parse.ts';

export interface AstMatch {
  type: string;
  line: number;
  column: number;
  start: number;
  end: number;
  snippet: string;
}

export function queryAst(code: string, selector: string, maxResults = 50, snippetChars = 240): { matches: AstMatch[]; total: number; parseErrors: number } | { error: string } {
  let sel: ReturnType<typeof esquery.parse>;
  try {
    sel = esquery.parse(selector);
  } catch (e) {
    return { error: `invalid selector: ${(e as Error).message.slice(0, 200)}` };
  }
  const parsed = parseCode(code);
  const lines = new LineIndex(code);
  const fallback = (n: { type: string }) => (visitorKeys as Record<string, string[]>)[n.type] ?? [];
  let found: { type: string; start: number; end: number }[];
  try {
    found = esquery.match(parsed.program as never, sel, { visitorKeys: visitorKeys as never, fallback: fallback as never }) as never;
  } catch (e) {
    return { error: `query failed: ${(e as Error).message.slice(0, 200)}` };
  }
  const matches = found.slice(0, maxResults).map((n) => {
    const line = lines.lineOf(n.start);
    const text = code.slice(n.start, n.end);
    return {
      type: n.type,
      line,
      column: n.start - lines.starts[line - 1]! + 1,
      start: n.start,
      end: n.end,
      snippet: text.length > snippetChars ? `${text.slice(0, snippetChars)}…[+${text.length - snippetChars} chars]` : text,
    };
  });
  return { matches, total: found.length, parseErrors: parsed.remainingErrors.length };
}
