# jsa rules

esquery rules over the oxc-parser ESTree AST, loaded by `loadRules(dirs)` (`packages/core/src/analysis/rules.ts`).
Every `*.yml` / `*.yaml` file under a rule directory (recursive) holds **one rule (a mapping) or a list of rules**.
Rules are validated at load time; any problem throws `invalid rule '<id>' in <file>: <reason>`.

## Schema

| key | required | meaning |
|---|---|---|
| `id` | yes | unique, `^[a-z0-9][a-z0-9-]*$`; prefix by dialect: `wsh-`, `node-`, `common-` |
| `title` | yes | one line, shown in reports |
| `category` | yes | `execution` `network` `persistence` `credential-access` `collection` `discovery` `evasion` `obfuscation` `exfiltration` `impact` `defense-evasion` |
| `severity` | yes | `info` `low` `medium` `high` |
| `dialects` | no | list of `jscript` `node` `browser`. The rule runs when the layer's dialect is in the list or `unknown`. Omit for dialect-independent rules. |
| `selector` | yes | esquery selector (parsed once at load; the `!` subject marker is rejected) |
| `capture` | no | `name: path`: values recorded in `RuleHit.values` (see Captures) |
| `where` | no | `name: regex`: the capture must exist and match, otherwise the hit is dropped |
| `unless` | no | `name: regex`: the hit is dropped if the capture exists and matches |
| `description` | no | free text |
| `tags` | no | list of strings (e.g. ATT&CK ids) |

Regexes in `where` / `unless` are `/pattern/flags` (flags `imsu`; `g`/`y` are ignored) or a bare pattern.
**Use single-quoted YAML scalars** for selectors and regexes so backslashes stay literal
(`'/^WScript\.Shell$/i'`; a literal backslash in a registry path is `'\\'`; a single quote inside is `''`).

## How the AST looks when rules run

The engine walks the AST once and evaluates rules **bottom-up** (when a node is left), dispatching on the selector's
subject node type. By then the node's subtree has been normalised:

- `x["Run"]` is rewritten to `x.Run` (computed string-literal properties that are identifiers), so
  `callee.property.name` selectors see bracket access too.
- Constant expressions are folded into synthetic `Literal` nodes: `"Wscr" + "ipt.Shell"`, template literals without
  expressions, `String.fromCharCode(<numbers>)`, `[<strings>].join(<string>)`, `"a".concat(<strings>)`.
  Rules whose subject is `Literal` also see folded literals.

Write rules so that the **subject is the outermost node you test** (e.g. the `CallExpression`, reaching into it with
attribute paths like `[callee.property.name="Run"]`). Ancestor conditions (`CallExpression Literal`) work, but the
ancestor itself has not been normalised yet when the subject is evaluated.

Put string conditions in `capture` + `where` rather than in selector attributes: captures see folded and resolved
values, attribute regexes only see the raw node.

## Captures

`path` is dot-separated relative to the matched node: property names and array indexes (`arguments.0`,
`callee.property.name`, `arguments.length`). Two pseudo segments: `$text` (source text of the node at that point,
whitespace collapsed, max 200 chars) and `$name` (dotted static name, e.g. `child_process.exec`).

A path that ends on an AST node is turned into a string in this order:

1. constant fold (`"Wscr" + "ipt.Shell"` → `WScript.Shell`);
2. identifier → its single resolved binding (declarator init, or argument at the call sites when it is a parameter),
   e.g. `var p = "ADODB.Stream"; new ActiveXObject(p)` → `ADODB.Stream`;
3. partial fold of `+` chains / templates with `${…}` for unknown parts and symbolic bases
   (`os.homedir() + "/.npmrc"` → `~/.npmrc`, `sh.ExpandEnvironmentStrings("%TEMP%") + "\\x.exe"` → `%TEMP%\x.exe`);
4. dotted static name (`process.execPath`, `WScript.ScriptFullName`);
5. otherwise the node's source text (max 120 chars). Arrays give their length; primitives `String(value)`.

## Example

```yaml
- id: wsh-regwrite-run-key
  title: Registry Run key written (autostart persistence)
  category: persistence
  severity: high
  dialects: [jscript]
  selector: 'CallExpression[callee.property.name="RegWrite"]'
  capture: { key: arguments.0, value: arguments.1 }
  where: { key: '/\\CurrentVersion\\(Run|RunOnce)\b/i' }
```

## Files

- `wsh/activex.yml`: COM object creation by ProgID (WScript.Shell, FSO, MSXML2/WinHttp, ADODB.Stream, Shell.Application,
  Schedule.Service, WMI, XMLDOM + `bin.base64`).
- `wsh/behaviour.yml`: Run/Exec/ShellExecute (+runas), RegWrite (Run keys), file drops, Startup folder, environment
  expansion, self-reference/self-delete, Sleep, XMLHTTP open, WMI queries (AV/VM discovery), scheduled tasks.
- `node/modules.yml`: `require` of built-ins (also aliased `d("http")`, `_global.r("os")`), child_process, network, vm,
  computed `require`, `require` aliasing.
- `node/behaviour.yml`: exec/spawn, `node -e` spawning, detached processes, vm execution, process.env (full / secret
  vars), host recon, sensitive reads, persistence writes, npm lifecycle keys, http(s)/net/WebSocket/DNS, Buffer
  base64/hex decoding (+ into eval), createDecipheriv, Python bootstrap.
- `common/dynamic-code.yml`: eval, Function constructor, `.constructor(code)`, string timers, document.write, atob,
  fromCharCode, unescape, XOR decode loops, debugger, toString integrity checks.
- `common/indicators.yml`: LOLBin/download command lines, credential/wallet paths, Ethereum JSON-RPC methods,
  Telegram/Discord exfiltration, IP-geolocation services, fetch.
