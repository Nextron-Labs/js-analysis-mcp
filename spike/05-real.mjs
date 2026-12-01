// Check 5: run the spike pipeline (patched webcrack -> oxc-parser -> esquery rules + IOC regex) on one real sample.
// Usage: node 05-real.mjs <sample> <iocs.json> <outdir>   (sample code is only ever parsed, or evaluated by
// webcrack's string-array decoder inside isolated-vm; never run directly.)
import { webcrack } from './patched/webcrack-index.js';
import { parseSync, visitorKeys } from 'oxc-parser';
import esquery from 'esquery';
import ivm from 'isolated-vm';
import fs from 'node:fs';
import path from 'node:path';

const [samplePath, iocPath, outDir] = process.argv.slice(2);
const src = fs.readFileSync(samplePath, 'utf8');
const iocs = JSON.parse(fs.readFileSync(iocPath, 'utf8'));

let sandboxCalls = 0;
const sandbox = async (code) => {
  sandboxCalls++;
  const iso = new ivm.Isolate({ memoryLimit: 128 });
  try {
    const ctx = await iso.createContext();
    await ctx.eval('globalThis.atob=(s)=>{const c="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";let o="",b=0,n=0;for(const ch of String(s).replace(/=+$/,"")){const v=c.indexOf(ch);if(v<0)continue;b=(b<<6)|v;n+=6;if(n>=8){n-=8;o+=String.fromCharCode((b>>n)&255)}}return o};');
    await ctx.eval('globalThis.TextDecoder=class{decode(b){b=b||[];let o="",i=0;while(i<b.length){let c=b[i++];if(c<128)o+=String.fromCharCode(c);else if(c<224)o+=String.fromCharCode(((c&31)<<6)|(b[i++]&63));else if(c<240)o+=String.fromCharCode(((c&15)<<12)|((b[i++]&63)<<6)|(b[i++]&63));else{let u=((c&7)<<18)|((b[i++]&63)<<12)|((b[i++]&63)<<6)|(b[i++]&63);u-=65536;o+=String.fromCharCode(55296+(u>>10),56320+(u&1023))}}return o}};');
    return await ctx.eval(code, { timeout: 10000, copy: true });
  } finally { if (!iso.isDisposed) iso.dispose(); }
};

// Ground truth: literal-ish IOCs from the manual report.
const truth = {
  ip: iocs.network.c2_ips.map((x) => x.ip),
  url_path: iocs.network.url_paths,
  domain: iocs.network.domains,
  header: iocs.network.headers,
  wallet: [iocs.blockchain.wallet],
  xor_key: iocs.keys_and_ids.xor_keys,
  campaign_id: iocs.keys_and_ids.campaign_ids,
  marker: ['M260630A', 'NPM_WS_SHIM', 'RS260605', '.npm-ws', 'helloipbot', 'socket.io-client', ',./,./,./'],
};
const truthHits = (code) => Object.fromEntries(Object.entries(truth).map(([k, vs]) => [k, vs.filter((v) => code.includes(v))]));

const rules = {
  child_process: 'CallExpression[callee.name="require"][arguments.0.value="child_process"]',
  spawn_exec: 'CallExpression[callee.property.name=/^(spawn|exec|execSync|execFile|fork)$/]',
  eval_call: 'CallExpression[callee.name="eval"]',
  function_ctor: 'NewExpression[callee.name="Function"], CallExpression[callee.name="Function"]',
  http_req: 'CallExpression[callee.property.name=/^(request|get)$/][callee.object.name=/^(https?|_?http\\w*)$/]',
  fetch: 'CallExpression[callee.name="fetch"]',
  process_env: 'MemberExpression[object.name="process"][property.name="env"]',
  homedir: 'CallExpression[callee.property.name="homedir"]',
  fs_write: 'CallExpression[callee.property.name=/^(writeFileSync|writeFile|appendFileSync|copyFileSync|renameSync)$/]',
  string_literal_count: 'Literal[value=/./]',
};

const analyze = (code, label) => {
  const t0 = performance.now();
  const r = parseSync('s.js', code, { sourceType: 'script', preserveParens: false });
  const parseMs = Math.round(performance.now() - t0);
  const hits = {};
  for (const [k, sel] of Object.entries(rules)) {
    try { hits[k] = esquery.query(r.program, sel, { visitorKeys, fallback: (n) => visitorKeys[n.type] ?? [] }).length; }
    catch (e) { hits[k] = `ERR ${e.message.slice(0, 60)}`; }
  }
  return { label, bytes: code.length, parseMs, parseErrors: r.errors.length, firstError: r.errors[0]?.message, stmts: r.program.body.length, rules: hits, truth: truthHits(code) };
};

const result = { sample: samplePath, before: analyze(src, 'input') };
const t0 = performance.now();
try {
  const wc = await webcrack(src, { sandbox, jsx: false, unpack: true });
  result.webcrack = { ms: Math.round(performance.now() - t0), sandboxCalls, bundleModules: wc.bundle ? wc.bundle.modules.size : 0 };
  const outFile = path.join(outDir, path.basename(samplePath).replace(/(\.raw|\.js)?$/, '.webcrack.js'));
  fs.writeFileSync(outFile, wc.code);
  result.webcrack.out = outFile;
  result.after = analyze(wc.code, 'webcrack');
} catch (e) {
  result.webcrack = { ms: Math.round(performance.now() - t0), sandboxCalls, error: e.message.slice(0, 300) };
}
console.log(JSON.stringify(result));
