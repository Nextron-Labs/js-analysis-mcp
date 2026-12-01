// Helper for hostile.test.ts: analyse one generated hostile input; runs in a child process so a native crash
// shows up as a non-zero exit/signal instead of killing the test runner.
import { analyzeBytes } from '../../src/index.ts';

const kind = process.argv[2];
const code =
  kind === 'parens' ? '('.repeat(20000) + '1' + ')'.repeat(20000)
  : kind === 'brackets' ? 'var a = ' + '['.repeat(15000) + ']'.repeat(15000) + ';'
  : kind === 'calls' ? 'f' + '('.repeat(16000) + ')'.repeat(16000) + ';'
  : 'var x = ' + Array.from({ length: 60000 }, (_, i) => `"a${i}"`).join('+') + ';';
const r = await analyzeBytes(new TextEncoder().encode(code), { name: `${kind}.js`, unwrap: false });
process.stdout.write(JSON.stringify({ layers: r.layers.length, errors: r.errors.length }));
