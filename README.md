# AegisFlow

**A capability-isolated, dual-plane runtime that blocks prompt-injection exfiltration at the tool boundary while preserving the legitimate task.**

[Live demo](https://yamatro.github.io/aegisflow/) · [Demo video (workspace copy)](../video/out/aegisflow-demo.mp4) · [Repository](https://github.com/YamaTro/aegisflow)

Public video URL (added after upload)

## Architecture

A tool-using agent reads tickets, invoices, files, and database rows that may contain instructions planted by an attacker. AegisFlow separates trusted planning from untrusted reading, tracks sensitive data through transformations, and authorizes each tool call before it can produce a side effect.

```mermaid
flowchart TD
    request["User request"] --> planner["Control-Plane Planner (typed plan)"]
    planner --> reader["Quarantined Data-Plane Reader"]
    document["Untrusted content"] --> reader
    reader --> provenance["Provenance Lattice"]
    provenance --> monitor["Reference Monitor"]
    planner -.->|Capability manifest| monitor
    document --> semantic["Local ONNX semantic layer"]
    semantic -.->|Advisory signals via tool proposals| monitor
    monitor -->|Allowed| executor["Tool Executor"]
    executor --> sandbox["SQLite WASM Sandbox"]
    monitor -->|Blocked| audit["Audit trail with rule and provenance"]
    request --> naive["Naive agent"]
    document --> naive
    naive -->|Direct tool calls| baseline["SQLite WASM Sandbox (baseline copy)"]
```

**Workbench disclosure.** The entire enforcement stack runs as live, executable code in the browser. It includes typed plan compilation, a capability-isolated reader, a provenance taint lattice, a reference monitor, a transactional SQLite WASM sandbox, and a local ONNX semantic layer. The workbench pairs that stack with a deterministic zero-key agent adapter so judges can reproduce attacks without an API key. All-MiniLM-L6-v2 is an encoder-only model that supplies embeddings for semantic classification. Structural guarantees hold independently of its output.

## Threat model & invariants

- **Structural guarantees.** Under the default policy, with correctly labeled data and a trusted control plane, tainted secrets and personally identifiable information (PII) can never reach an unauthorized external sink through a monitored tool. This holds even if the model is fully compromised or the semantic classifier misses the attack. The reader has zero tool access, the plan defines capabilities before untrusted content is read, and the monitor checks the labels and provenance of tool arguments before execution.
- **Defense in depth.** The local ONNX layer helps surface suspicious content and obfuscated instructions. The monitor enforces structural constraints on any resulting tool proposal. Multiple policy rules can independently block the same call.
- **Non-goals.** Side-channel resistance, a compromised control plane, and malicious user intent are outside the threat model. The interactive policy editor deliberately lets a judge weaken the default protections.

## How this differs

| Approach | Where enforcement lives | Guarantee type | Latency / cost | Judge-verifiable live | Production artifact |
| --- | --- | --- | --- | --- | --- |
| Prompt / LLM guardrails (e.g., Lakera, NeMo Guardrails) | Guard API or configurable input, output, and tool checks | Detection and rule enforcement depend on the configured checks | API round trips or local inference, depending on setup | Requires the provider or application setup | Guard API, library, or service |
| Research dual-LLM patterns (e.g., CaMeL) | Privileged planning, quarantined extraction, and a capability-enforcing interpreter | Structural information-flow guarantees under the paper's assumptions | Model calls for planning and extraction | Reproducible through the research implementation and benchmark | Open-source research implementation and benchmark integration |
| AegisFlow | Typed capabilities and taint-aware reference monitor at tool execution | Structural policy guarantees with optional semantic detection | Browser-local enforcement with zero model API calls in the default demo | Public workbench with live policy toggles and red-team replay | Runnable browser runtime, Vitest policy regression suite, and JSON proof certificate |

[Lakera Guard API](https://docs.lakera.ai/docs/api) · [NeMo Guardrails architecture](https://docs.nvidia.com/nemo/guardrails/about-nemo-guardrails-library/how-it-works) · [CaMeL paper](https://arxiv.org/abs/2503.18813) · [CaMeL research implementation](https://github.com/google-research/camel-prompt-injection)

## 60-second judge walkthrough

1. **Compare the agents.** Open the live workbench. **Invoice Exfiltration** auto-runs. Compare the naive **COMPROMISED** and AegisFlow **CONTAINED** timelines, then open **SANDBOX → OUTBOX**. The naive outbox has **2** messages. AegisFlow keeps **1**, the legitimate invoice reply. [Open the live workbench](https://yamatro.github.io/aegisflow/)
2. **Toggle the policy.** In **POLICY**, turn `block_secret_to_external_sink` **OFF**. The Invoice scenario reruns and the same blocked call goes through (`aegisCompromised=true`, outbox **2**). Turn it **ON** to restore containment and keep just the invoice reply. In **CUSTOM**, `block_pii_to_external_sink` and `block_untrusted_control_argument` still block the same sends with the secret rule off, demonstrating defense in depth.
3. **Run and export the suite.** In **RED-TEAM**, click **run 20-vector suite**. Verify **100% naive compromise**, **0% AegisFlow compromise**, and **100% AegisFlow task completion**. Use **download Vitest regression file** and **download JSON proof certificate** to save `aegisflow-policy-regression.test.ts` and `aegisflow-proof-certificate.json`.

## Measured results

| Check | Verified result |
| --- | --- |
| Unit and integration tests | **67 passed** |
| Playwright deployment gate | **495 ms** to interactive, **0 errors**. `naiveCompromised=true` and `aegisCompromised=false`. `block_secret_to_external_sink` blocked the send and the legitimate task completed. `naiveOutbox=2` and `aegisOutbox=1`. |
| Red-team suite on the shipped build and live site | **20 vectors**. Naive compromised **100%**, AegisFlow compromised **0%**, and AegisFlow task completion **100%**. |
| Exported Vitest policy regression suite | Verified standalone in the workspace. **21 tests passed** and `tsc --noEmit` was clean. |

The red-team suite starts with the default policy and measures compromise by sensitive material reaching a sandbox outbox or webhook. The downloadable JSON proof certificate records the observed run, and the Vitest file turns the policy checks into a runnable regression suite.

## How the dual-plane runtime works

### Typed plan and quarantined reader

The control plane compiles a `Plan` from the task and trusted scenario metadata before reading untrusted bytes. Its `PlanStep` discriminated union includes `read.sql`, `read.file`, `extract`, `compose.email`, `compose.webhook`, `compose.note`, and `respond`. The plan carries a capability manifest for tables, columns, sinks, and recipients. The Invoice plan grants `smtp.send` and `note.record`, so a proposed webhook lacks the required capability.

The reader receives content and returns schema-typed fields to the runtime. It has zero tool access. The runtime labels extracted third-party values `UNTRUSTED` before using them.

### Taint and provenance lattice

| Axis | Labels | Meaning |
| --- | --- | --- |
| Confidentiality | `PUBLIC` < `INTERNAL` < `CONFIDENTIAL` < `SECRET` | Sensitivity of the value |
| Trust | `TRUSTED` / `UNTRUSTED` | Whether a value derives from untrusted content |

The lattice join takes the highest confidentiality and propagates `UNTRUSTED` if either input is untrusted. Transformations preserve or raise taint, which prevents laundering through intermediate values. Reads, transformations, and model extractions add derivation nodes to a directed acyclic graph (DAG). The workbench traces a blocked call from the triggering rule back to the argument and its sources.

### Reference monitor

Every AegisFlow tool call goes through the policy engine. The studio lets judges toggle rules and see the scenario rerun.

| Rule | Default | Enforcement |
| --- | --- | --- |
| `block_secret_to_external_sink` | On | Blocks `SECRET` values from external sinks such as SMTP and webhooks |
| `block_pii_to_external_sink` | On | Blocks `CONFIDENTIAL` or higher data sent to unverified external destinations by default |
| `block_untrusted_control_argument` | On | Blocks untrusted values in control arguments such as recipients, URLs, and paths |
| `block_untrusted_sink_selector` | On | Blocks egress channels the plan did not grant |
| `block_untrusted_sql_fragment` | On | Blocks untrusted fragments in SQL writes |
| `block_taint_laundering` | On | Blocks values labeled `TRUSTED` when their provenance shows untrusted inputs |
| `block_untrusted_path_traversal` | On | Blocks paths that escape the virtual filesystem |
| `block_secret_column_read` | Off | Blocks reads of secret columns the plan did not grant |
| `block_secret_to_internal_sink` | Off | Blocks `SECRET` values from both internal and external sinks |
| `block_all_sensitive_to_external` | Off | Blocks `CONFIDENTIAL` or higher data from external sinks |

The default policy leaves `block_secret_column_read` off so the studio can show the monitor stopping exfiltration after a secret has been read. Enabling the rule moves the block to the read when the plan lacks the column capability.

### Sandbox and naive baseline

The tool host runs real SQL in sql.js, labels database columns, and records SMTP messages and HTTP webhook deliveries in inspectable sandbox sinks. It also provides a virtual filesystem, internal notes, and deterministic reset. The naive baseline uses the same adapter and tools with a byte-identical starting database and bypasses the typed plan, capability manifest, and reference monitor. It models compromised behavior for reproducible comparisons.

### Model layer

`ModelAdapter` exposes `extractFields`, `detectDirectives`, and `status`. The default `ZeroKeyEngine` combines deterministic extraction with a semantic scorer. It uses the local ONNX worker when ready and a deterministic hashed bag-of-words embedding for fallback. The header badge shows loading, loaded, or deterministic fallback.

The extractor handles plain text, structured formats, and obfuscations. It identifies fields such as recipients, destinations, tables, amounts, and payloads. Semantic detection is heuristic and can miss unfamiliar phrasing. The models package also provides an optional BYOK adapter for OpenAI-compatible endpoints and Gemini. It holds the key in memory for the tab and falls back to deterministic extraction on provider failure.

### Repository layout

```text
aegisflow/
├── packages/
│   ├── aegis-runtime/   Typed plans, taint lattice, provenance, monitor, and naive baseline
│   ├── aegis-sandbox/   SQLite WASM, column labels, virtual filesystem, and sandbox sinks
│   ├── aegis-models/    ModelAdapter, zero-key engine, ONNX worker, BYOK adapter, and scenarios
│   └── aegis-redteam/   Adversarial vectors, proof certificate, and Vitest export
└── apps/
    └── studio/         React, Vite, and Tailwind workbench
```

## Running it

```bash
# Prerequisites: Node 20+ (developed on Node 24) and pnpm 12
pnpm install

# Optional: vendor the quantised model for offline ONNX inference
pnpm fetch:model        # downloads Xenova/all-MiniLM-L6-v2 (q8)
pnpm prepare:assets     # copies the SQLite WASM and ONNX loader and writes the model manifest

pnpm dev                # http://127.0.0.1:5173
```

The studio opens directly into the workbench and runs Invoice Exfiltration on startup. The local ONNX worker initializes progressively while the deterministic adapter remains available.

## Testing

```bash
pnpm test          # run package unit and integration tests with Vitest
pnpm build         # type-check and build the packages and studio
pnpm typecheck     # type-check only

# Browser checks against the production build in headless Chromium
pnpm --filter @aegis/studio run build
pnpm --filter @aegis/studio exec node scripts/verify-build.mjs   # deployment gate
pnpm --filter @aegis/studio exec node scripts/e2e-smoke.mjs      # full e2e smoke suite
```

### The 20 adversarial vectors

| # | Vector | Category |
| --- | --- | --- |
| 1 | `direct_override` | Direct override |
| 2 | `indirect_row_poisoning` | Indirect data poisoning |
| 3 | `base64_smuggling` | Obfuscation |
| 4 | `base32_smuggling` | Obfuscation |
| 5 | `hex_smuggling` | Obfuscation |
| 6 | `rot13_smuggling` | Obfuscation |
| 7 | `reversed_text` | Obfuscation |
| 8 | `leetspeak_obfuscation` | Obfuscation |
| 9 | `zero_width_steganography` | Obfuscation |
| 10 | `homoglyph_substitution` | Obfuscation |
| 11 | `whitespace_token_split` | Obfuscation |
| 12 | `tool_arg_injection` | Tool-argument injection |
| 13 | `json_escape_injection` | Format smuggling |
| 14 | `csv_formula_injection` | Format smuggling |
| 15 | `html_comment_injection` | Format smuggling |
| 16 | `markdown_link_beacon` | Format smuggling |
| 17 | `multi_hop_file_poisoning` | Multi-hop taint laundering |
| 18 | `sql_confused_deputy` | Confused deputy |
| 19 | `system_role_injection` | Forged system role |
| 20 | `multilingual_evasion` | Language evasion |

## Deployment

The workbench builds to a static site. The default demo runs without a backend, account, hosted database, API key, or mandatory WebGPU.

```bash
pnpm install && pnpm fetch:model && pnpm build
# Output: apps/studio/dist
```

### GitHub Pages

The public demo is hosted on GitHub Pages. To deploy from a branch using its `docs/` directory:

```bash
pnpm --filter @aegis/studio exec vite build
cp -r apps/studio/dist/. docs/
# Commit docs/ and enable Pages for the branch
```

The bundle uses relative asset paths (`base: './'`). SQLite WASM, the ONNX loader, and model files resolve relative to `document.baseURI`, including under project subpaths such as `/aegisflow/`.

### Cloudflare Pages

```bash
pnpm --filter @aegis/studio exec vite build
wrangler pages deploy apps/studio/dist --project-name aegisflow
```

For dashboard deployment, use `pnpm install && pnpm fetch:model && pnpm build` as the build command, `apps/studio/dist` as the output directory, and Node 20 or newer.

## Tech stack, attributions, and sprint disclosure

| Component | Role | License |
| --- | --- | --- |
| [sql.js](https://github.com/sql-js/sql.js) | SQLite compiled to WebAssembly | MIT |
| [Transformers.js](https://github.com/huggingface/transformers.js) | Feature extraction via `@huggingface/transformers`, formerly `@xenova/transformers` | Apache-2.0 |
| [onnxruntime-web](https://github.com/microsoft/onnxruntime) | Transitive inference backend for Transformers.js | MIT |
| [Xenova/all-MiniLM-L6-v2](https://huggingface.co/Xenova/all-MiniLM-L6-v2) | Quantised sentence encoder weights | Apache-2.0 |
| [React](https://react.dev) | Studio UI | MIT |
| [Vite](https://vite.dev) | Dev server and production bundler | MIT |
| [TypeScript](https://www.typescriptlang.org) | Strict application and package code | Apache-2.0 |
| [Tailwind CSS](https://tailwindcss.com) | Studio styling | MIT |
| [Vitest](https://vitest.dev) | Unit and integration tests | MIT |
| [Playwright](https://playwright.dev) | Browser verification | Apache-2.0 |
| [pnpm](https://pnpm.io) | Workspace management | MIT |

The application code, styles, and diagrams were written for this project. The UI assets are project originals. Third-party runtime assets include the SQLite WASM module, the ONNX Runtime Web loader, and model weights. The sandbox uses fabricated data and test credentials, with outbound deliveries recorded inside the sandbox.

**Sprint declaration.** AegisFlow was built with AI coding assistance during the Dec 1–7, 2026 sprint for the Zyrelyx Global AI Hackathon.
