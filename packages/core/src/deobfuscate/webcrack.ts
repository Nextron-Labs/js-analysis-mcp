// Thin wrapper around webcrack (patched by scripts/patch-webcrack.mjs). Babel-based; text in, text out.
import fs from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { webcrack } from 'webcrack';
import type { SandboxEval } from '../types.ts';

export interface WebcrackOutcome {
  code: string;
  changed: boolean;
  ms: number;
  bundleModules: number;
  error?: string;
}

const PATCH_MARK = '/* jsa-patch: split control-flow pass */';
let patchState: boolean | undefined;

/** True when the split-control-flow patch is applied to the installed webcrack. */
export function isWebcrackPatched(): boolean {
  if (patchState !== undefined) return patchState;
  try {
    const require = createRequire(import.meta.url);
    let dir = path.dirname(require.resolve('webcrack'));
    while (!fs.existsSync(path.join(dir, 'package.json'))) dir = path.dirname(dir);
    patchState = fs.readFileSync(path.join(dir, 'dist/index.js'), 'utf8').includes(PATCH_MARK);
  } catch {
    patchState = false;
  }
  return patchState;
}

export async function runWebcrack(code: string, sandbox: SandboxEval): Promise<WebcrackOutcome> {
  const t0 = performance.now();
  try {
    const res = await webcrack(code, { sandbox, jsx: false, unpack: true, deobfuscate: true, unminify: true, mangle: false });
    return {
      code: res.code,
      changed: res.code !== code,
      ms: Math.round(performance.now() - t0),
      bundleModules: res.bundle ? res.bundle.modules.size : 0,
    };
  } catch (e) {
    return { code, changed: false, ms: Math.round(performance.now() - t0), bundleModules: 0, error: (e as Error).message.slice(0, 500) };
  }
}
