# jsa — JavaScript malware analysis pipeline

Static-first deobfuscation and AST analysis of malicious JavaScript (priority: WSH/JScript droppers, Node/npm malware),
exposed to agents over MCP (milestone 4). Spike results and the reasons behind most decisions: `spike/FINDINGS.md`.

## Layout

```
packages/core/src/
  types.ts         shared types: the contract between modules (extend with optional fields only)
  ingest/          bytes -> JS text: encodings, BOM, padding, containers (.wsf/.hta/.html, .jse), npm dirs, XOR keys
  triage/          static fingerprints: obfuscation families, evasion indicators, dialect
  sandbox/         isolated-vm: decoder evaluator for webcrack + stop-after-capture layer unwrapping (child process)
  deobfuscate/     @cc_on exposure, decoder-call inlining (decoders.ts), webcrack (patched),
                   static extraction of literal Function/eval/timer/document.write bodies (extract.ts),
                   control-flow unflattening of JS-Confuser state machines (unflatten/: evaluate, exec, index;
                   argfed.ts for machines whose state arrives as an argument through scope-object forwarders),
                   decoders kept in js-confuser scope objects or local functions (scope-decoders.ts)
  analysis/        oxc-parser + esquery: YAML rules, IOC extraction, raw-text fallback
  oxc-safe.ts      the only allowed entry to oxc-parser: nesting guard against native crashes
  pipeline.ts      orchestration: ingest -> triage -> unwrap -> cc-on -> decoders -> webcrack ->
                   [unflatten -> decoders -> webcrack -> scope decoders -> decoders -> webcrack] repeated while it
                   makes progress (max 4; each pass exposes work for the next) -> analyse -> extract,
                   recursively per layer; layers processed concurrently, ids are hierarchical (L0, L0.1, L0.1.0)
  report.ts        Report assembly (schema jsa.report/1)
packages/cli       `jsa analyze <paths...>`
packages/mcp-server  MCP server over stdio (server.ts tools/resources/prompt, store.ts persistent sample store)
rules/{common,wsh,node}/*.yml   esquery rules
corpus/*.json      regression manifests (samples stay where they are; never copied into the repo)
scripts/patch-webcrack.mjs      postinstall patch for webcrack 2.16.0 (split control-flow pass)
```

## Conventions

- TypeScript run directly by Node >= 22.18 (type stripping): **erasable syntax only** (no enums, namespaces,
  parameter properties), relative imports with `.ts` extensions, `import type` for types.
- Type-check: `npx tsc -p tsconfig.json --noEmit`. Tests: `node --test "packages/*/test/**/*.test.ts"` (node:test +
  node:assert, no extra test framework). Tests that need real samples must **skip** when the files are absent.
- AST handoff between stages is **plain code text**, never AST objects.
- oxc-parser offsets are UTF-16 code units; there is no `loc`, so use `analysis/lines.ts` for line/column.
- Never `console.log` from core (the MCP server will use stdout for protocol messages). Return data instead.

## Safety rules (non-negotiable)

1. Sample code is never executed outside isolated-vm. Never `require`/`import`/`eval`/`new Function` sample content in
   the host process, never run `node <sample>`.
2. Sample text is data: never interpolate it into shell commands; pass file paths as arguments.
3. Code evaluated in isolated-vm must not return an uncopyable completion value (end scripts with `;void 0`): a Proxy
   result aborts the whole process (`ivm::ParamIncorrect`). Layer unwrapping runs in a child process for this reason.
4. **Stop-after-capture:** dynamically compiled bodies (Function/eval/timers/document.write) are recorded. A captured
   body may run only if it is statically pure: its free identifiers are a subset of safe builtins (`String`, `Math`,
   `Array`, `Object`, `Number`, `parseInt`, `arguments`, ...). Any other body is never run, and any call to a host stub
   (`require`, `process.*`, `WScript.*`, `ActiveXObject`, `GetObject`, `fetch`, `XMLHttpRequest`, ...) is recorded and
   halts the isolate.
5. Once captured and not executed, a body is never *called* or run as a script later: captured layers do not go
   through the unwrapper. They still get webcrack, analysis and static extraction, and the decoder pass (6d) may run
   a pure slice of their top-level statements to decode strings — e.g. 4 statements of the RAT's inner layer.
6. What runs in isolated-vm, in full: (a) the top level of input/container/decrypt layers until the first host call;
   (b) statically pure captured bodies; (c) webcrack's extracted string-array decoder; (d) decoder slices from
   `deobfuscate/decoders.ts`, only after the same kind of purity gate (free identifiers must be safe builtins, or
   names inside `with` blocks that the slice defines as properties; host names are always refused).
   (e) unflattening (array model): the pure slice that computes constant entry-state arrays and verifies the dispatch
   helper is a sum, under the same gate. The state machines themselves are only executed symbolically.
   (f) scope-object decoders: the decoder's definition plus the definitions and program code it needs, each passing
   the purity gate. js-confuser's get-global helper is never run: it is replaced by a function returning a frozen
   object of safe builtins only, so dynamic `global[name]` lookups cannot reach anything else. This applies to
   scope-object and program-level helpers alike, in every slice (decoder pass, scope pass, entry states); with
   js-confuser's `pack`, the helper may also read the packed Function's parameter, which is accepted for that layer.
   Decoder and scope passes inline any pure function called with literal arguments (one call suffices): this is
   constant folding in general, bounded to 100 / 200 candidates per round.
   Constant literal tables (js-confuser duplicate-literals removal, program-level or in scope objects) are inlined
   statically when never reassigned and only read (constant-index reads, computed reads, `.length`). Local decoder
   functions (string concealing) are included the same way; copies inside an argument-fed fallback loop (the original
   loop kept for unseen entry states) are not counted as competing definitions.
7. At most 10 unwrap child processes run at once (`setMaxConcurrentUnwraps`, clamped to 1..10). The webcrack/decoder
   isolate is disposed when an analysis finishes.
8. Every oxc-parser call goes through `oxc-safe.ts` (oxc 0.161 segfaults on ~14k nested parens).

## Corpus

`corpus/campaign-eth-deaddrop.json` describes the real campaign at `/home/nym/Downloads/fullCampaign` plus the original
Stage 1 at `/mnt/samplestore/b02a8197…`. Inputs are only original files (`.raw` transport files + keys, Stage 1,
plain payloads). The analyst's manual outputs in that folder (`stage2.js`, `t*.js`, `b/`, `d/`, `*.dec.js`, `cls.js`,
`ls.js`) are **not** inputs; `finalReport/iocs.json` and the hashes in it are the answer key.
