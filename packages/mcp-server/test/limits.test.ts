import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { analyzeBytes } from '@jsa/core';
import { createServer } from '../src/server.ts';
import { SampleStore } from '../src/store.ts';

type ToolResult = { content: { text: string }[]; isError?: boolean };

test('a catastrophic regex is stopped and the server stays responsive', { timeout: 120_000 }, async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'jsa-redos-'));
  const { server } = createServer({ store: new SampleStore(dir) });
  const [ct, st] = InMemoryTransport.createLinkedPair();
  await server.connect(st);
  const c = new Client({ name: 't', version: '1' });
  await c.connect(ct);
  try {
    const a = await c.callTool({ name: 'analyze_sample', arguments: { content: `var a = "${'a,'.repeat(20000)}";`, name: 'r.js', unwrap: false } });
    const id = JSON.parse((a as ToolResult).content[0]!.text.split('\n').slice(2).join('\n')).sample_id;
    const t0 = Date.now();
    const slow = c.callTool({ name: 'search_code', arguments: { sample_id: id, pattern: '([^;]*,)*QQQ', regex: true } });
    // While the pattern runs in its worker, other tools still answer.
    const list = await c.callTool({ name: 'list_samples', arguments: {} });
    assert.ok(Date.now() - t0 < 2000, 'list_samples answered while the search ran');
    assert.ok(!(list as ToolResult).isError);
    const r = (await slow) as ToolResult;
    assert.ok(r.isError && /longer than 3 s/.test(r.content[0]!.text), r.content[0]!.text);
    assert.ok(Date.now() - t0 < 10_000);
    const bad = (await c.callTool({ name: 'search_code', arguments: { sample_id: id, pattern: '(', regex: true } })) as ToolResult;
    assert.ok(bad.isError && /Invalid regular expression/.test(bad.content[0]!.text));
  } finally {
    await c.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('store: listing loads no layer code and the full-report cache is bounded', { timeout: 120_000 }, async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'jsa-store-'));
  try {
    const writer = new SampleStore(dir);
    for (let i = 0; i < 25; i++) writer.put(await analyzeBytes(new TextEncoder().encode(`var v${i} = "http://h${i}.example.invalid/";`), { name: `s${i}.js`, unwrap: false }));
    assert.equal(writer.cachedReports, 20);
    const reader = new SampleStore(dir);
    assert.equal(reader.list().length, 25);
    assert.equal(reader.cachedReports, 0, 'list() must not load reports');
    const first = reader.list().at(-1)!.id;
    assert.ok(reader.get(first)!.layers[0]!.code.includes('http://h0.example.invalid/'));
    assert.equal(reader.cachedReports, 1);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
