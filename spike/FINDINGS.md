# Spike findings (2026-12-01)

Environment: Node v22.23.1 (Fedora package, no corepack → use **npm workspaces**, not pnpm).
Versions: webcrack 2.16.0, oxc-parser 0.161.0 (native linux-x64-gnu binding), esquery 1.7.0, isolated-vm 6.2.0,
javascript-obfuscator 5.11.0 (test-fixture generator only).

Fixtures: `samples/wsh-dropper.js`, `samples/node-stealer.js` (benign, `.invalid` domains), each obfuscated with
three javascript-obfuscator profiles (`light`, `rc4`, `heavy`) by `make-obfuscated.mjs`.

## 1. isolated-vm — works (`01-isolated-vm.mjs`)
- Prebuilt binary loads on Node 22; eval, `copy: true` results, timeout (200 ms) and memoryLimit (16 MB) all enforced;
  process survives OOM of an isolate.
- No host globals leak (`require`, `process`, `fetch` undefined).
- **`atob`/`btoa` are not available in the isolate** → our sandbox must inject polyfills.
- webcrack's own `createNodeSandbox()` sets a 10 s timeout but **no memoryLimit** (isolated-vm default 128 MB) and a new
  isolate per call → we pass our own `sandbox` (memoryLimit + shorter timeout). Verified: `webcrack(code, { sandbox })` works.

## 2. webcrack — complete on javascript-obfuscator output after a 2-line patch (`02*.mjs`)
- All 6 variants: 10/10 key strings recovered (incl. rc4 + base64 + chained wrappers), 13–57 ms each, 1 sandbox call.
- **Gap in stock webcrack 2.16.0:** with the `heavy` profile, proxy objects (`{ FMext: "GET", XTqUa: (a,b)=>a==b }`)
  and control-flow-flattened `switch` loops stay in place, e.g. `new ActiveXObject(_0x59ab0a.oFYjB)` instead of
  `new ActiveXObject("ADODB.Stream")`. Strings still show up as literals, but AST rules keyed on call shape miss them.
- **Root cause (bisected in `02f-bisect.mjs`):** the `splitStrings` obfuscator option. Proxy values become
  `"0|5" + "|4|2"` concatenations, which don't match webcrack's `stringLiteral()` matcher. `merge-strings` runs in the
  *same single traversal* as `control-flow-object`/`control-flow-switch`, so the merged literal is never re-examined.
  Not the cause: the `var B = A` alias (webcrack handles aliases), `transformObjectKeys`, dead code, number expressions.
- **Fix (verified):** in the deobfuscate stage, run `[merge-strings, dead-code]` as one pass and
  `[control-flow-object, control-flow-switch]` as a second pass. Heavy output then equals light output (817 bytes),
  and `ADODB.Stream`, `os.homedir() + "/.npmrc"`, `execSync("whoami")` all appear in the expected call shapes.
  Patched copy: `patched/webcrack-index.js`. Apply with patch-package; worth sending upstream as a PR.
- webcrack's deobfuscate stage **returns early when it finds no string array** (and when no `sandbox` is passed), so
  re-running webcrack on already-decoded code does nothing. The re-run tests in `02b`/`02c` were invalid for that reason.
  Any extra control-flow cleanup on later fixpoint rounds must come from our own passes, not a second webcrack run.
- Plugins (`plugins: { afterParse | afterPrepare | afterDeobfuscate | afterUnminify | afterUnpack }`) work and get the
  Babel API → our custom passes can run inside webcrack without an extra print/re-parse round trip.
- **Scope caveat:** only tested on javascript-obfuscator (obfuscator.io) output we generated. Real WSH droppers often use
  char-code arithmetic, `Function`-constructor chains, custom concatenation and packers, which webcrack does not target.
- String-presence is a misleading quality metric; the regression harness must check AST-level results (rule hits).

## 3. oxc-parser (`03-oxc.mjs`)
- **Offsets are UTF-16 code units** (`node.start` = JS string index) → `code.slice(start,end)` and magic-string work directly.
  No `loc` → build our own line-offset index for line/column.
- `range: true` adds `[start,end]`; `preserveParens` true/false made no difference to esquery results.
- JScript:
  - **`/*@cc_on ... @*/` content is a comment** → ActiveXObject inside is invisible. Pre-pass needed to expose it.
  - `with`, legacy octal, `Enumerator`/`GetObject`, HTML-like comments: parse fine in `script` mode.
- **Error recovery is weak:** one `var a = ;` → `program.body` empty, everything lost. Need a fallback
  (Babel `errorRecovery`, or chunked parse + raw-text string/IOC scan) and must report parse errors in output.
- Top-level `return` → error but body kept; use `sourceType: 'commonjs'` for Node samples.
- 5.1 MB input: parse 137 ms. A naive JS walk of the AST took 688 ms → use oxc's `Visitor` / esquery, not ad-hoc recursion.

## 4. esquery on oxc AST — works (`04-esquery.mjs`)
- `esquery.query(program, selector, { visitorKeys, fallback })` with oxc's exported `visitorKeys` works; attribute regex,
  child/descendant combinators, `.arguments` field selectors all fine.
- Rule hits after webcrack: ProgIDs, `.Run`, registry Run key, `require("child_process")`, `https.request`, `process.env`.
  Missed: `ADODB.Stream` and `.npmrc`/`.ssh` reads — both because of the proxy-object gap above.

## Consequences for the build
1. Use npm workspaces.
2. Own sandbox wrapper: memoryLimit, timeout, atob/btoa polyfills, isolate reuse per job.
3. Patch webcrack (patch-package, upstream PR) for the splitStrings ordering bug. Priority custom passes (as webcrack
   plugins where possible): `@cc_on` exposure, eval/Function layer unwrapping, char-code/concat folding; a standalone
   proxy-object/CFF pass only if real samples need it on later fixpoint rounds.
4. Parse-failure fallback path + parse errors surfaced in reports/MCP results.
5. Line index helper for oxc offsets.
6. Regression corpus asserts on rule hits, not just strings.
7. javascript-obfuscator pulls `@vercel/blob → zod` with a high-severity advisory; keep it a devDependency only.

---

# Real samples: Node.js loader chain with Ethereum dead-drop C2 (`/home/nym/Downloads/fullCampaign`)

Corpus = payloads as delivered, after transport XOR; all hash-verified against `finalReport/iocs.json` except `s.js`.
The decrypted files (`cls.js`, `ls.js`, `boot.dec.js`, `cb.dec.js`) are reproduced byte-for-byte from the `.raw`
files plus keys found in earlier stages (see below), so the corpus should be stored as `.raw` + key lineage.
Manual-analysis outputs (`stage2.js`, `t*.js`, `b/`, `d/`, `*.py`) are **not** inputs; `iocs.json` is the answer key.

| Sample | What it is | Result |
|---|---|---|
| `s.js` | Stage 1, obfuscator.io + dictionary packer + `Function` layer. **Not** the hashed original (`b02a8197…`, 28,279 B is missing; this is 27,964 B, probably whitespace padding stripped). | webcrack first **timed out**: the decoder uses `new TextDecoder()`, missing in isolated-vm → throws → rotator `while(!![]){try…catch{push(shift())}}` spins forever. With a TextDecoder polyfill: decoded in 96 ms. Payload still hidden behind the `Function` layer. |
| `s3/cls.js`, `s3/ls.js` | `/0x/cls`, `/0x/ls` loaders, light obfuscation | webcrack fine; IOCs already visible. |
| `s4/boot.dec.js` | `/$/boot`, obfuscator.io (rc4) | webcrack 377 ms → gained 5 URL paths, `bootstrap.pypa.io`, XOR key `q4FZ…`, both campaign IDs, `socket.io-client`. |
| `s4/cb.dec.js` | `/0x/clb` RAT: `Function("eTyqmr", "<153 KB>")` | webcrack no-op (correct). Needs layer unwrapping. |
| `s4/npm-migrate.raw` | persistence, plain JS | Rules hit: child_process, spawn/exec ×3, process.env ×7, fs writes ×6, homedir. |
| `s4/js.raw` | 1.4 MB `inz` template | webcrack no-op, 2.9 s. Custom: TEA-like string decryptor (`0x9e3779b9`), 124 KB numeric array, 1.3 MB `while(sum(state)) switch` machine. Out of scope for v1. |

## Dynamic layer unwrapping works (`08-unwrap.mjs`)
- Sample runs only inside isolated-vm; `Function` (incl. `Function.prototype.constructor`) and `eval` hooked to record
  each compiled body; `require`/`module`/`process` are inert stubs that record calls.
- `s.js` → layer0 = dictionary-packer decoder (890 B), layer1 = Stage 2 (16,674 B). **layer1 + "\n" has SHA-256
  `ec74bf99…` = report's `stage2_decoded`.** Recorded `require` calls: http, https, zlib, url, child_process.
  Static analysis of layer1: wallet `0x1eef…`, both `/0x/*` XOR keys, 5 RPC domains, `/0x/cls` + `/0x/ls`.
- `cb.dec.js` → inner body 153,570 B (same as manual `d/inner.js` minus newline).
- **isolated-vm can abort the whole Node process** (`ivm::ParamIncorrect`) when an eval's completion value is an
  uncopyable object (a Proxy). Always end evaluated code with `;void 0` and run unwrapping in a child process.
- After capture, the payload keeps running inside the isolate until it hits a missing API (here `AbortController`).
  Contained, but the build needs an explicit policy (time budget, stop after capture, record attempted requires).

## Transport XOR chaining
Keys found in Stage 2 / boot decrypt the next stage exactly: `cls.raw`, `cb.raw` ← `q4FZkxX{!h,Sr3=@`;
`ls.raw` ← `y-p_>d$0B&@^1aQk`; `boot.raw` ← `ThZG+0jfXE6VAGOJ`. → When an input isn't JS, try XOR with
keys/strings extracted from related samples and record lineage (parent sample, key).

## RAT inner layer: JS-Confuser-style (not handled by webcrack)
- One decoder `XoM8TPS(0xN)` called 1,557 times (custom base64 alphabet `…+-$` + LZString-like decompressor).
- Control flow flattened into `function*` generators with `with(...) switch(...)`.
- Integrity check: a function's `toString()` with whitespace stripped (so reformatting can break it).
→ Needs a generic **decoder-call inlining pass**: find a function called many times with only literal arguments,
  evaluate those calls in the sandbox (with its setup code), inline the results. Generator/`with` CFF is a later problem.

## Updated consequences for the build
8. Sandbox globals must include `TextDecoder`/`TextEncoder` as well as `atob`/`btoa`. The spike polyfill
   (`sandbox-globals.mjs`) ignores the encoding label and `ArrayBuffer` input; the real one must support utf-8, utf-16le
   and latin1 and **throw** on anything else (a silent mis-decode is worse than an error).
9. Layer unwrapping (dynamic capture in isolated-vm, child process) is core, not optional: needed for 2 of 7 JS payloads,
   including Stage 1.
10. Generic decoder-call inlining pass for non-obfuscator.io string decoders.
11. Triage must recognise and *name* families it can't fully handle (JS-Confuser CFF, `inz` state machine), so an agent
    knows to switch to targeted tools instead of trusting a "finished" result.
12. Non-JS input → XOR-with-known-keys attempt + sample lineage in the store.
13. Regression corpus: compare extracted IOCs against `iocs.json` and layer hashes against `hashes_sha256`.
