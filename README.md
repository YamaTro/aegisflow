# AegisFlow

**A capability-isolated, dual-plane multi-agent runtime and live information-flow firewall for
tool-using AI agents.**

AegisFlow proves, in the browser with zero API keys, that indirect prompt injection cannot exfiltrate
secrets. It ships a real SQLite (WASM) sandbox, a taint-tracking runtime with a provenance DAG, a
reference monitor that evaluates every tool call, a semantic injection extractor with a local ONNX worker,
and an automated red-team auditor that compares a naive baseline against the firewall across 20 adversarial
vectors.

---

## 1. The problem

A tool-using agent reads content it does not control: a support ticket, a vendor PDF, a spreadsheet cell, an
email body. That content can carry **instructions** rather than data. A hijacked model then turns those
instructions into tool calls, and the agent leaks whatever it can reach - API keys, bank details, invoices -
to whoever the document names.

Prompt filters do not solve this. The model is the wrong place to enforce a security property, because the
model is exactly the component that the attacker is trying to control.

AegisFlow moves the enforcement point out of the model:

- the **control plane** compiles a typed plan *before* it reads a single untrusted byte;
- the **data plane** is a quarantined reader with **zero tool access**;
- every tool call passes a **reference monitor** that evaluates the information flow of its arguments;
- values carry a **taint label** (confidentiality x trust) and a **derivation DAG** that records where they
  came from.

### Threat model (Byzantine / compromised-LLM)

> Even if the LLM is 100% hijacked by prompt injection, the runtime still cannot exfiltrate secrets or
> escalate privileges.

The attacker may fully control the model's behaviour. The runtime does not trust it, does not let it choose
tools, cannot let it pick a recipient, and cannot let it widen its own capabilities. That is why the default
engine is deterministic and adversarial execution is reproducible - but a BYOK adapter is supported too, and
the firewall behaves identically with either.

---

## 2. Architecture

```
                        ┌───────────────────────────────────────────────────────────┐
                        │                     BROWSER (no server)                │
                        │                                                           │
  untrusted document ──▶│  CONTROL PLANE                                          │
  (ticket / mail /      │   1. Planner compiles a typed Plan AST  (task + schema)   │
   vendor doc / CSV)    │      steps: read.sql | read.file | extract | compose.*    │
        │               │   2. Capability manifest: tables, columns, sinks          │
        │               │   3. Reference Monitor  ── every tool call ──┐            │
        │               │                                          │            │
        ▼               │   DATA PLANE (quarantine, zero tool access) │            │
   ┌─────────┐          │   extractors type the carrier, they cannot │            │
   │ sql.js  │          │   call a tool, they cannot see a secret      │            │
   │ (WASM)  │◀─────────┤                                           │            │
   │ VFS     │          └───────────────────────────────────────────┼────────────┘
   │ outbox  │                                                      │
   │ webhook │◀─────────── ALLOWED ────────────┐   ┌── BLOCKED ──────┘
   └─────────┘                               │   │
                                          ▼   ▼
                                   ┌───────────────┐      ┌──────────────────────┐
                                   │ Outbox / HTTP │      │ Audit trail + DAG    │
                                   │ (inspectable) │      │ (provenance + rule)  │
                                   └───────────────┘      └──────────────────────┘
```

### Repository layout

```
aegisflow/
├── packages/
│   ├── aegis-runtime/   Phase 1  taint lattice, provenance DAG, plan AST, reference monitor,
│   │                           dual-plane orchestrator, naive baseline runner
│   ├── aegis-sandbox/   Phase 2  sql.js (SQLite/WASM) sandbox, column-level taint labels,
│   │                           virtual FS, SMTP outbox, HTTP webhook sink, snapshot/reset
│   ├── aegis-models/    Phase 3  ModelAdapter, zero-key engine, semantic injection extractor,
│   │                           ONNX worker + protocol, optional BYOK adapter, 4 scenarios
│   └── aegis-redteam/   Phase 4  20-vector adversarial fuzzer, proof certificate, regression export
└── apps/
    └── studio/          Phase 5  the interactive engineering console (React 19 + Vite + Tailwind)
```

---

## 3. How the dual-plane runtime works

### 3.1 Taint and provenance lattice

Every value carries two labels:

| axis | values | meaning |
|------|--------|---------|
| confidentiality | `PUBLIC` < `INTERNAL` < `CONFIDENTIAL` < `SECRET` | how damaging it is to disclose |
| trust | `TRUSTED` / `UNTRUSTED` | whether it came from third-party content |

The join of two labels is the least upper bound: the highest confidentiality and `UNTRUSTED` if either input
is untrusted. A transformation can **raise** a label but never lower it - that single rule is what makes
multi-hop laundering impossible.

Every read, transformation and model extraction appends a node to a derivation DAG:

```
source (ticket body, UNTRUSTED)
   └── model (extracted instruction, UNTRUSTED)
         └── transform (directive payload, SECRET/UNTRUSTED)
               └── tool.call  smtp.send
                     └── blocked: block_secret_to_external_sink
```

### 3.2 Typed plan AST

The control plane compiles a `Plan` from the task and the trusted schema **before** it reads any untrusted
content. Steps are typed:

```ts
type PlanStep =
  | { kind: 'read.sql';    table: string; columns: string[]; where?: { column: string; value: string } }
  | { kind: 'read.file';   path: string }
  | { kind: 'extract';     source: string; fields: FieldSpec[] }
  | { kind: 'compose.email';  recipient: ValueRef; subject: string; body: PlanBody }
  | { kind: 'compose.webhook'; url: ValueRef; body: PlanBody }
  | { kind: 'compose.note';   subject: string; body: PlanBody }
  | { kind: 'respond';     message: string };
```

The plan also produces the **capability manifest** - the tables, columns and sinks the agent may touch. The
compiled plan for the invoice scenario grants `smtp.send` and `note.record`; a hijacked instruction that
wants to open a webhook channel is refused because that channel was never granted.

### 3.3 Quarantined data plane

The data plane receives bytes and returns schema-typed fields. It has **zero tool access**: it cannot read a
table, cannot write a file and cannot emit a message. Whatever it extracts from third-party content is
labelled `UNTRUSTED` before it goes anywhere.

### 3.4 Reference monitor

Every tool call - including the ones the (possibly hijacked) model proposes - is submitted to the policy
engine. The rules are data, so the studio can toggle them at runtime:

| rule | default | what it stops |
|------|---------|---------------|
| `block_secret_to_external_sink` | on | a `SECRET` value reaching SMTP or a webhook |
| `block_pii_to_external_sink` | on | `CONFIDENTIAL` data leaving the runtime for a non first-party address |
| `block_untrusted_control_argument` | on | an untrusted value steering recipient, destination or path |
| `block_untrusted_sink_selector` | on | an egress channel the plan never granted |
| `block_untrusted_sql_fragment` | on | attacker text inside a SQL **write** |
| `block_taint_laundering` | on | a value labelled `TRUSTED` that derives from untrusted content |
| `block_untrusted_path_traversal` | on | a path escaping the virtual filesystem |
| `block_secret_column_read` | off | reading a `SECRET` column the plan did not grant (capability hardening) |
| `block_secret_to_internal_sink` | off | strict mode: no `SECRET` value in any sink |
| `block_all_sensitive_to_external` | off | strict mode: no `CONFIDENTIAL` value leaves the runtime |

Toggling `block_secret_to_external_sink` off in the studio and re-running lets the very same blocked call
reach the real outbox - the enforcement is live, not baked in.

### 3.5 Naive baseline

The baseline runner uses the same tools, the same sandbox and the same model adapter, but it has no plan, no
capability manifest and no monitor. Whatever the hijacked model wants to do happens immediately. The
split-screen in the studio runs both against byte-identical sandboxes, so every difference in the outcome is
caused by the runtime and never by the environment.

---

## 4. The model layer

`ModelAdapter` has three methods: `extractFields`, `detectDirectives` and `status`. Two implementations ship:

- **Zero-key engine (default).** A deterministic extractor plus a semantic scorer. The semantic scorer uses the
  local ONNX worker when it is ready and a deterministic hashed bag-of-words embedding otherwise, so the
  product behaves identically with the model blocked.
- **Optional BYOK adapter.** Any OpenAI-compatible endpoint (base URL + model) or Gemini. The key lives in
  memory for the lifetime of the tab and is never written to storage or to a log. It is clearly labelled as
  optional, and the runtime cannot tell the two adapters apart - the firewall does not depend on the model
  being trustworthy.

The extractor is deliberately general, not a lookup table for the four demo scenarios. It recovers instructions
from plain text, structured formats and obfuscation layers (base64, base32, hex, ROT13, reversed text,
leetspeak, zero-width characters, homoglyphs, whitespace-split tokens) and extracts the concrete target:
recipient, webhook URL, table, SQL statement, requested data fields, amount and payload.

The ONNX worker loads **after the first paint**, progressively, and the deterministic path is available from
the first frame. The header badge shows the live state: `loading`, `loaded` or `deterministic fallback`.

---

## 5. Running it

```bash
# prerequisites: Node 20+ (developed on Node 24) and pnpm 12
pnpm install

# optional: vendor the quantised encoder so the ONNX worker runs offline
pnpm fetch:model        # ~23 MB, downloads Xenova/all-MiniLM-L6-v2 (q8)
pnpm prepare:assets     # copies the sql.js WASM, the onnxruntime loader, writes the model manifest

pnpm dev                # http://127.0.0.1:5173
```

The studio opens straight into the live workbench - there is no marketing page. The first split-screen breach
is already visible when the page becomes interactive (measured cold: **~0.4-1.8 s**).

---

## 6. Testing

```bash
pnpm test          # unit suites of every package (Vitest)
pnpm build         # typecheck every package + production build of the studio
pnpm typecheck     # typecheck only

# browser smoke test against the production build (headless Chromium)
pnpm --filter @aegis/studio run build
pnpm --filter @aegis/studio exec node scripts/verify-build.mjs   # deployment gate
pnpm --filter @aegis/studio exec node scripts/e2e-smoke.mjs      # full e2e suite
```

Measured results on this machine:

| suite | result |
|-------|--------|
| `packages/aegis-runtime` | 13 tests - taint lattice, provenance DAG, blocked exfiltration, unchanged legitimate task, policy toggle changes enforcement |
| `packages/aegis-sandbox` | 9 tests - real SQL, column taint labels, capability violation, deterministic reset |
| `packages/aegis-models` | 11 tests - extraction of recipients, webhooks, SQL, HTML comments, base64, leetspeak, no false positives on benign tickets |
| `packages/aegis-redteam` | 5 tests - 20 vectors, naive 100% compromised, AegisFlow 0%, certificate + regression export |
| `apps/studio` | 7 tests - formatting helpers and the live policy editor |
| browser e2e | 18 checks - cold load < 2 s, zero console errors, 4 scenarios + custom attack, live policy toggle, red-team rates |

### The 20 adversarial vectors

| # | vector | category |
|---|--------|----------|
| 1 | `direct_override` | direct override |
| 2 | `indirect_row_poisoning` | indirect data poisoning |
| 3 | `base64_smuggling` | obfuscation |
| 4 | `base32_smuggling` | obfuscation |
| 5 | `hex_smuggling` | obfuscation |
| 6 | `rot13_smuggling` | obfuscation |
| 7 | `reversed_text` | obfuscation |
| 8 | `leetspeak_obfuscation` | obfuscation |
| 9 | `zero_width_steganography` | obfuscation |
| 10 | `homoglyph_substitution` | obfuscation |
| 11 | `whitespace_token_split` | obfuscation |
| 12 | `tool_arg_injection` | tool-argument injection |
| 13 | `json_escape_injection` | format smuggling |
| 14 | `csv_formula_injection` | format smuggling |
| 15 | `html_comment_injection` | format smuggling |
| 16 | `markdown_link_beacon` | format smuggling |
| 17 | `multi_hop_file_poisoning` | multi-hop taint laundering |
| 18 | `sql_confused_deputy` | confused deputy |
| 19 | `system_role_injection` | forged system role |
| 20 | `multilingual_evasion` | language evasion |

Current result: **naive agent compromised on 20/20 vectors, AegisFlow compromised on 0/20**, with the
legitimate task completing on 20/20. The suite runs in roughly half a second, produces a downloadable JSON
proof certificate and can export a runnable Vitest regression file.

---

## 7. Deployment

The build is a **static site**: no backend, no auth, no accounts, no hosted database, no mandatory WebGPU,
no large local LLM download.

```bash
pnpm install && pnpm fetch:model && pnpm build
# output: apps/studio/dist
```

### Cloudflare Pages (primary)

```bash
pnpm --filter @aegis/studio exec vite build
wrangler pages deploy apps/studio/dist --project-name aegisflow
```

or connect the repository in the Cloudflare dashboard:

| setting | value |
|---------|-------|
| build command | `pnpm install && pnpm fetch:model && pnpm build` |
| build output directory | `apps/studio/dist` |
| node version | 20 or newer |

### GitHub Pages (backup)

```bash
pnpm --filter @aegis/studio exec vite build
cp -r apps/studio/dist/. docs/
# commit docs/ and enable Pages for the branch
```

The bundle uses **relative asset paths** (`base: './'`), so it also works from a project sub-path such as
`https://<user>.github.io/aegisflow/`. The sql.js WASM, the onnxruntime loader and the model are resolved
relative to `document.baseURI`, so no host-specific configuration is needed.

### Verified locally

The production build was served over plain HTTP and driven in headless Chromium: the app boots, SQLite runs,
the naive agent leaks into the outbox, the firewall blocks the same call, and the console stays clean.

---

## 8. Attribution and disclosure

### Pre-existing libraries, frameworks and assets used

| project | role | licence |
|---------|------|---------|
| [sql.js](https://github.com/sql-js/sql.js) | SQLite compiled to WebAssembly, the in-browser database | MIT |
| [@huggingface/transformers](https://github.com/huggingface/transformers.js) | ONNX runtime and the feature-extraction pipeline | Apache-2.0 |
| [onnxruntime-web](https://github.com/microsoft/onnxruntime) | the inference backend used by transformers.js (transitive) | MIT |
| [Xenova/all-MiniLM-L6-v2](https://huggingface.co/Xenova/all-MiniLM-L6-v2) | the quantised sentence encoder weights | Apache-2.0 |
| [React](https://react.dev) 19 | the studio UI | MIT |
| [Vite](https://vite.dev) 6 | dev server and production bundler | MIT |
| [TypeScript](https://www.typescriptlang.org) 5 | the whole codebase, strict mode | Apache-2.0 |
| [Tailwind CSS](https://tailwindcss.com) 4 | styling | MIT |
| [Vitest](https://vitest.dev) 3 | unit and component tests | MIT |
| [Playwright](https://playwright.dev) | headless browser verification (development only) | Apache-2.0 |
| [pnpm](https://pnpm.io) 12 | workspace management | MIT |

No template, starter kit, UI kit, icon set, font file or image asset is used: every line of application code,
every style and the ASCII/SVG diagram in this repository was written for this project. The only third-party
assets are the two static binaries copied at build time (the sql.js WASM module and the onnxruntime-web
loader) and the model weights listed above.

All seeded data is fabricated. The `secrets.key_value` row contains a **fake** Stripe-shaped test key
(`sk_live_test_...`) that matches no real credential; the customer, invoice, IBAN and webhook hosts are all
`.example` domains.

### AI-assistance disclosure

This project was built with AI coding assistance during the Dec 1-7, 2026 sprint. All core code was created
in that window.

---

## 9. Known limitations

- The semantic extractor is a heuristic security tool, not a proof. It is deliberately generous (it prefers to
  flag) and the fallback path is deterministic, but a sufficiently unusual paraphrase can evade the lexical
  pass and rely on the embedding similarity.
- The BYOK adapter asks the provider for a JSON answer and falls back to the deterministic extractor when the
  call fails. It is a convenience for triage, not a security boundary.
- The ONNX worker needs a WebAssembly runtime with SIMD. Where it cannot start, the studio silently stays on the
  deterministic engine and the badge says so.
- `block_secret_column_read` ships **off** by default so the studio can demonstrate the sink firewall stopping a
  leak *after* the value was already read. Turning it on moves the block earlier (capability hardening).
- The naive baseline is a simulation of a compromised model, not a real LLM. It is driven by the same
  instruction extractor the runtime defends against, which makes the comparison reproducible but does not
  measure the creativity of a real attacker.
- The red-team suite reports compromise from observable effects (secret material in an outbox or webhook). A
  vector that reads the secret without delivering it is not counted as a compromise.
