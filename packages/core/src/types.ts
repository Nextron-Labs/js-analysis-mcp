// Shared types for @jsa/core. Module owners: keep these stable; extend by adding optional fields.

/** Where a piece of code came from. Each layer is one node in a sample's layer tree. */
export type LayerKind =
  | 'input' // the file as given (after text decoding)
  | 'container' // script extracted from HTML/HTA/WSF, decoded JScript.Encode, npm package file
  | 'decrypt' // transport decryption (e.g. XOR with a key found in a related sample)
  | 'unwrap-function' // body captured from Function(...) / new Function(...) / x.constructor(...)
  | 'unwrap-eval' // body captured from eval(...)
  | 'unwrap-timer' // body captured from setTimeout/setInterval(string)
  | 'unwrap-write' // body captured from document.write / similar sinks
  | 'deobfuscated'; // output of the static deobfuscation chain (webcrack + our passes)

export interface Layer {
  id: string; // 'L0', 'L1', ... unique within one report
  parent: string | null;
  kind: LayerKind;
  /** Human-readable provenance, e.g. 'Function(args=["eTyqmr"])', 'xor key=q4FZ…', 'wsf <script> #2'. */
  via: string;
  sha256: string;
  size: number; // UTF-16 code units of `code`
  code: string;
  /** Set when this layer was analysed (deobfuscated layers and leaf layers). */
  analysis?: LayerAnalysis;
  /** Triage of this layer's code (set for input/container/decrypt/unwrap layers). */
  triage?: TriageResult;
  /** Unwrapped layers only: whether the sandbox ran this body (pure decoder) or stopped before it. */
  executed?: boolean;
  /** Function-body layers only: the parameter names the body was compiled with (e.g. Function("eTyqmr", body)). */
  params?: string[];
}

// ---------------------------------------------------------------- ingest

export type TextEncodingName = 'utf-8' | 'utf-16le' | 'utf-16be' | 'latin1';

export interface IngestOptions {
  /** Original file name, used for type hints (.js/.jse/.wsf/.hta/.html/.json, package dirs). */
  name?: string;
  /** XOR keys to try when the input is not text/JS (from related samples or the user). */
  candidateKeys?: string[];
  /** Max bytes accepted (default 32 MiB). */
  maxBytes?: number;
}

export interface IngestResult {
  sha256: string; // of the raw bytes
  size: number; // raw bytes
  name?: string;
  encoding: TextEncodingName | 'binary';
  hadBom: boolean;
  /** One or more JS code units extracted from the input (one per <script>, per package file, ...). */
  scripts: IngestedScript[];
  /** Evasion / format indicators noticed while ingesting (padding, encoding, encoded script, ...). */
  indicators: Indicator[];
  /** Set when the input could not be turned into JS text. */
  error?: string;
}

export interface IngestedScript {
  code: string;
  kind: LayerKind; // 'input' | 'container' | 'decrypt'
  via: string;
  /** e.g. 'jscript' when it came from a .jse/.wsf/.hta with language JScript; 'node' for npm package files. */
  dialectHint?: 'jscript' | 'node' | 'browser';
  /** For npm packages: relative path inside the package and whether a lifecycle script/main/bin points to it. */
  packagePath?: string;
  entryPoint?: string; // e.g. 'scripts.postinstall', 'main', 'bin.foo'
}

// ---------------------------------------------------------------- triage

export interface Indicator {
  id: string; // stable kebab-case id, e.g. 'whitespace-padding', 'utf16-encoded', 'jscript-encode'
  detail: string;
  severity: 'info' | 'low' | 'medium' | 'high';
}

export type ObfuscationFamilyId =
  | 'obfuscator-io' // javascript-obfuscator / obfuscator.io string array (+rotator/decoders)
  | 'dictionary-packer' // custom decoder function + Function constructor via ['constructor'] lookup
  | 'function-wrapper' // Function("args", "<body>") / new Function(...) with a literal body
  | 'eval-packer' // eval(function(p,a,c,k,e,d){...}) and similar
  | 'jsfuck'
  | 'aaencode'
  | 'jjencode'
  | 'js-confuser' // generator/with control-flow flattening, integrity checks, many decoder calls
  | 'state-machine' // large while(cond) switch(state) machine, e.g. the 'inz' template
  | 'charcode-arith' // String.fromCharCode with computed arguments, heavy char-code arithmetic
  | 'cc-on' // JScript conditional compilation /*@cc_on ... @*/
  | 'minified'
  | 'none';

export interface FamilyMatch {
  id: ObfuscationFamilyId;
  confidence: number; // 0..1
  evidence: string[];
  /** True when the pipeline has no (complete) handler: the agent should not trust a "finished" result. */
  unsupported: boolean;
}

export interface TriageResult {
  families: FamilyMatch[];
  indicators: Indicator[];
  stats: { size: number; lines: number; maxLineLength: number; entropy: number; stringLiteralRatio?: number };
  dialect: 'jscript' | 'node' | 'browser' | 'unknown';
}

// ---------------------------------------------------------------- sandbox / unwrap

export interface UnwrapOptions {
  /** Wall-clock budget for running the sample in the isolate (default 15000 ms). */
  timeoutMs?: number;
  memoryLimitMb?: number; // default 256
  /** Max captured bodies before stopping (default 50). */
  maxCaptures?: number;
}

export interface CapturedBody {
  kind: 'unwrap-function' | 'unwrap-eval' | 'unwrap-timer' | 'unwrap-write';
  args: string[]; // parameter names for Function(...)
  body: string;
  /** Whether the isolate was allowed to run this body (only statically pure decoders may run). */
  executed: boolean;
  reason: string; // why it was or was not executed
}

export interface HostCall {
  api: string; // 'require', 'process.*', 'WScript.*', 'ActiveXObject', 'GetObject', 'fetch', 'XMLHttpRequest', ...
  args: string[];
}

export interface UnwrapResult {
  captures: CapturedBody[];
  hostCalls: HostCall[];
  /** Why execution ended: 'completed' | 'halted-after-capture' | 'halted-host-call' | 'timeout' | 'error' | 'crashed'. */
  stop: 'completed' | 'halted-after-capture' | 'halted-host-call' | 'timeout' | 'error' | 'crashed';
  error?: string;
  ms: number;
}

/** In-process evaluator for webcrack's decoder code (isolated-vm, limits, safe globals). */
export type SandboxEval = (code: string) => Promise<unknown>;

/** A SandboxEval that owns an isolate: call dispose() when done (idempotent; later calls create a new isolate). */
export type DisposableSandboxEval = SandboxEval & { dispose(): void };

// ---------------------------------------------------------------- analysis

export interface SourcePos {
  line: number; // 1-based
  column: number; // 1-based, UTF-16
  offset: number; // UTF-16 offset into the layer code
}

export type IocType =
  | 'url'
  | 'domain'
  | 'ipv4'
  | 'ipv6'
  | 'email'
  | 'url-path'
  | 'file-path'
  | 'registry-key'
  | 'eth-address'
  | 'btc-address'
  | 'command-line'
  | 'user-agent'
  | 'base64-blob'
  | 'hex-blob'
  | 'progid'
  | 'env-var';

export interface Ioc {
  type: IocType;
  value: string;
  layer: string;
  pos?: SourcePos;
  /** Where in the AST it was found: 'string-literal', 'template', 'concat-folded', 'comment', 'raw-text',
   * 'ast' (derived from code structure, e.g. `process.env.X` member access). */
  source: 'string-literal' | 'template' | 'concat-folded' | 'comment' | 'raw-text' | 'ast';
  context?: string; // short snippet
  /** Qualifier, e.g. 'private'/'loopback' for IPs, 'sensitive' for credential paths, 'length=N' for blobs. */
  note?: string;
  /** Occurrences of this (type, value) in the layer (IOCs are deduplicated per layer; pos is the first one). */
  count?: number;
}

export interface RuleHit {
  rule: string; // rule id
  title: string;
  category: string; // 'execution' | 'network' | 'persistence' | 'credential-access' | 'discovery' | 'evasion' | 'obfuscation' | ...
  severity: 'info' | 'low' | 'medium' | 'high';
  layer: string;
  pos: SourcePos;
  snippet: string;
  /** Captured values (e.g. the ProgID, the module name). */
  values?: Record<string, string>;
}

export interface ParseInfo {
  ok: boolean;
  errors: { message: string; pos?: SourcePos }[];
  /** True when the AST was empty/partial and only the raw-text fallback scan ran. */
  fallback: boolean;
  ms: number;
  /** oxc sourceType that produced the AST. */
  sourceType?: 'script' | 'module' | 'commonjs';
  /** 1-based lines blanked (offset-preserving) so that the rest of the file could be parsed. */
  blankedLines?: number[];
  /** Fraction (0..1) of non-whitespace source covered by the AST's top-level statements and comments. */
  coverage?: number;
}

export interface LayerAnalysis {
  parse: ParseInfo;
  iocs: Ioc[];
  hits: RuleHit[];
  /** Identifier names that look like keys/secrets used in XOR/crypto, collected for chaining. */
  keyCandidates: string[];
  /** Timing breakdown in ms (parse incl. repair, AST walk + rules + IOCs, finalisation, raw-text fallback). */
  timing?: { parse: number; walk: number; finalize: number; fallback: number; total: number };
}

// ---------------------------------------------------------------- deobfuscation / report

export interface StepLog {
  layer: string;
  step: string; // 'cc-on', 'webcrack', 'unwrap', ...
  ms: number;
  changed: boolean;
  detail?: string;
  error?: string;
}

export interface AnalyzeOptions extends IngestOptions {
  unwrap?: UnwrapOptions | false;
  /** Max nesting of unwrapped layers (default 8). */
  maxDepth?: number;
  /** Extra rule directories in addition to the built-in rules/. */
  ruleDirs?: string[];
  /** analyzeBatch: files analysed at once (default 10). Each running analysis owns one decoder isolate. */
  batchConcurrency?: number;
}

export interface Report {
  schema: 'jsa.report/1';
  tool: { name: 'jsa'; version: string };
  createdAt: string;
  sample: {
    sha256: string;
    size: number;
    name?: string;
    encoding: string;
    /** Set when the input had to be decrypted with a key found elsewhere (batch runs). */
    lineage?: { key: string; keySource?: string };
  };
  triage: TriageResult;
  layers: Layer[];
  steps: StepLog[];
  unwrap: (UnwrapResult & { layer: string })[];
  /** Deduplicated across layers, with the layer ids where each was seen. */
  summary: {
    iocs: { type: IocType; value: string; layers: string[] }[];
    hits: { rule: string; title: string; category: string; severity: string; count: number; layers: string[] }[];
    unsupported: ObfuscationFamilyId[];
    keyCandidates: string[];
  };
  errors: string[];
}
