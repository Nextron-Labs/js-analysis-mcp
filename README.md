# jsa

Static-first deobfuscation and AST analysis for malicious JavaScript (WSH/JScript droppers, Node/npm malware),
built on [webcrack](https://github.com/j4k0xb/webcrack) (Babel transforms) and
[oxc-parser](https://oxc.rs) (fast ESTree parsing for analysis). Usable from the CLI or by any MCP-capable agent.

```
ingest ─► triage ─► unwrap (isolated-vm, stop-after-capture) ─► @cc_on ─► decoders ─► webcrack ─► unflatten ─► oxc analysis ─► report
                        └── captured, not-executed bodies become child layers and go through the same steps

unflatten: JS-Confuser control-flow flattening (generator machines, whole-program state machines) is executed
symbolically from each constant entry state; state arithmetic disappears and the code is emitted as plain
if/else code, or as a compact renumbered dispatcher where real loops remain.
```

## Setup

Node >= 22.18 (runs the TypeScript sources directly), then:

```sh
npm install        # also patches webcrack (scripts/patch-webcrack.mjs)
npm run typecheck
npm test           # unit tests; real-sample tests skip when the corpus is absent
npm run test:corpus
```

## Usage

```sh
node packages/cli/src/main.ts analyze sample.js
node packages/cli/src/main.ts analyze stage1.js s3/cls.raw s3/ls.raw -o out   # batch: keys found in one sample decrypt others
node packages/cli/src/main.ts analyze ./suspicious-npm-package/ --json
```

Each run writes `out/<sha256 prefix>/report.json` (schema `jsa.report/1`) and `layers/<id>.<kind>.js`.

## MCP server (agents)

stdio server: `node packages/mcp-server/src/index.ts`. Claude Code:

```sh
claude mcp add jsa -- node /home/nym/Documents/js-analysis/packages/mcp-server/src/index.ts
```

Other clients (`mcpServers` JSON):

```json
{ "mcpServers": { "jsa": { "command": "node", "args": ["/home/nym/Documents/js-analysis/packages/mcp-server/src/index.ts"],
  "env": { "JSA_STORE_DIR": "/path/to/store" } } } }
```

| Tool | What it does |
|---|---|
| `analyze_sample` | Full pipeline on a path, inline content or base64; returns a compact summary + `sample_id` |
| `analyze_batch` | Related stages together; keys found in one sample decrypt the others (lineage recorded) |
| `list_samples` | Stored reports (persist across restarts) |
| `get_report` | One section: summary, triage, layers, steps, unwrap, iocs, hits, errors (paged, filterable) |
| `get_layer_code` | Layer code paged by line or by character (for minified one-liners) |
| `search_code` | Literal or regex search across layers, with line/column |
| `query_ast` | esquery selectors over a layer's AST |
| `transform_layer` | rename, replace_text, inline_decoders, webcrack, extract → new re-analysed layer |
| `sandbox_eval` | Pure expression (optionally with the sample's own decoder slice) in isolated-vm; only when `JSA_ENABLE_SANDBOX_EVAL=1` |

Resources: `jsa://sample/{id}/report`, `jsa://sample/{id}/layer/{layer}`. Prompt: `analyze-js-sample`.
Environment: `JSA_STORE_DIR` (default `~/.cache/jsa/store`), `JSA_ALLOWED_ROOTS` (restrict input paths),
`JSA_ENABLE_SANDBOX_EVAL=1`. All sample-derived output is marked as untrusted data; outputs are paged and capped.
Heavily obfuscated samples take time (the 1.4 MB 'inz' whole-program state machine: ~65 s; the 7-file reference
campaign: ~80 s). Claude Code's MCP tool timeout defaults to ~28 h (`MCP_TOOL_TIMEOUT`, ms), so it is unaffected. With
other clients, raise the tool timeout; long tools send progress notifications every 5 s when the client supplies a
progress token (they pause during long synchronous steps such as webcrack on a large layer).

## Safety model

Sample code never runs outside isolated-vm. Layer unwrapping runs in a child process; dynamically compiled bodies
are recorded and only statically pure decoders are executed. Calls to host APIs (`require`, `WScript`,
`ActiveXObject`, `fetch`, …) are recorded and stop the sandbox. Details: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).
