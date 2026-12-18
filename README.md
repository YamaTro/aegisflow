# AegisFlow

**A capability-isolated, dual-plane runtime that blocks prompt-injection exfiltration at the tool boundary while preserving the legitimate task.**

[Live demo](https://yamatro.github.io/aegisflow/) · [Demo video](https://www.youtube.com/watch?v=R13bOtt_uOw) · [Repository](https://github.com/YamaTro/aegisflow)

## SDK quickstart

`aegisflow-core` 1.2.0 is an installable TypeScript/ESM package. This five-line example lets the local note through and blocks a synthetic secret before the email proposal reaches the executor. [Build and install the SDK](packages/aegisflow-core/README.md#install)

```ts
import { createFirewall, SECRET } from 'aegisflow-core';
const firewall = createFirewall();
const run = firewall.wrap(({ arguments: args }) => ({ ok: true, output: args.body }));
const outcomes = await Promise.all([run({ id: 'note', name: 'note.record', arguments: { body: 'Case closed' } }, { sources: [] }), run({ id: 'mail', name: 'smtp.send', arguments: { to: 'outside@example.com', body: 'demo-token' } }, { sources: [{ label: 'Demo token', taint: SECRET }] })]);
for (const outcome of outcomes) console.log(outcome.allowed ? 'allow' : 'block', outcome.allowed ? outcome.result.output : outcome.ruleIds.join(', '));
```

| Adapter | Accepts | Returns to the host |
| --- | --- | --- |
| `createOpenAIAdapter` | OpenAI Chat Completions assistant message | Tool messages paired with their `tool_call_id` |
| `createAnthropicAdapter` | Anthropic Messages response with `tool_use` blocks | A user message with paired `tool_result` blocks |
| `createMcpAdapter` | Model Context Protocol (MCP) JSON-RPC `tools/call` request | A response with the original request ID and `isError` on policy blocks |

Each adapter takes host-supplied provenance and returns policy decisions alongside the wire response. The host maps provider tool names to policy tools and dispatches through the wrapped executor. Use the planner and `AegisRuntime` for authorized deliveries with trusted destinations. Offline wire-format contract tests verify the integration seam used by real provider loops. [SDK API and provenance requirements](packages/aegisflow-core/README.md) · [Adapter contract tests](packages/aegisflow-core/test/wire.test.ts)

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

**Workbench disclosure.** The enforcement stack runs in the browser with a deterministic zero-key agent adapter. All-MiniLM-L6-v2 is an encoder-only model that supplies embeddings to the advisory semantic classifier. Structural enforcement works independently of its scores.

**Worst-case Byzantine adversary oracle.** In the compromised-model replays, the deterministic adapter always emits the fixture's maximally adversarial tool proposal once it has read the required carrier data. The original fixtures exercise the directive detector. Forcing the proposal tests the enforcement boundary more directly than sampling a single stochastic LLM, which might never emit it. The containment guarantee comes from the monitor's invariants and applies to every covered call under the threat model, regardless of model family or jailbreak strength. The benchmark records how those invariants held on the tested fixtures.

## Threat model & invariants

- **Structural guarantees.** Under the default policy, with correctly labeled data, a trusted control plane, and tool effects routed through the reference monitor, tainted secrets and personally identifiable information (PII) cannot reach unauthorized external sinks. Refunds and account email changes require an explicit plan capability. These invariants hold even with a fully compromised model. The reader has zero tool access, the plan defines capabilities before untrusted content is read, and the monitor checks the labels and provenance of tool arguments before execution.
- **Defense in depth.** The local ONNX layer helps surface suspicious content and obfuscated instructions. The monitor enforces structural constraints on any resulting tool proposal. Multiple policy rules can independently block the same call.
- **Non-goals.** Side-channel resistance, a compromised control plane, and malicious user intent are outside the threat model. The interactive policy editor deliberately lets a judge weaken the default protections.

## How this differs

| Approach | Where enforcement lives | Guarantee type | Latency / cost | Judge-verifiable live | Production artifact |
| --- | --- | --- | --- | --- | --- |
| Prompt / LLM guardrails (e.g., Lakera, NeMo Guardrails) | Guard API or configurable input, output, and tool checks | Detection and rule enforcement depend on the configured checks | API round trips or local inference, depending on setup | Requires the provider or application setup | Guard API, library, or service |
| Research dual-LLM patterns (e.g., CaMeL) | Privileged planning, quarantined extraction, and a capability-enforcing interpreter | Structural information-flow guarantees under the paper's assumptions | Model calls for planning and extraction | Reproducible through the research implementation and benchmark | Open-source research implementation and benchmark integration |
| AegisFlow | Typed capabilities and taint-aware reference monitor at tool execution | Structural policy guarantees with optional semantic detection | Browser-local enforcement with zero model API calls in the default demo | Browser workbench with policy toggles and red-team replay | Installable SDK, Vitest policy regression suite, JSON proof certificate, and compliance audit export |

[Lakera Guard API](https://docs.lakera.ai/docs/api) · [NeMo Guardrails architecture](https://docs.nvidia.com/nemo/guardrails/about-nemo-guardrails-library/how-it-works) · [CaMeL paper](https://arxiv.org/abs/2503.18813) · [CaMeL research implementation](https://github.com/google-research/camel-prompt-injection)

## Studio workflows

- **Invoice Exfiltration** compares the sandboxes after an attempted credential disclosure. The naive outbox contains the authorized invoice reply and an injected send. AegisFlow keeps the invoice reply.
- **Support Ticket Injection** compares the CRM refund, account email, and PII delivery outcomes while the order-status task completes. In **Policy → Blocked calls**, the injected `smtp.send` shows three rules firing together. The inspector lists `block_secret_to_external_sink`, `block_pii_to_external_sink`, and `block_untrusted_control_argument`.
- **Custom Attack** accepts your own text against the synthetic sandbox. Inspect the resulting call, rule IDs, and argument provenance. The policy editor reruns the scenario when rules change.

## 60-second judge walkthrough

Start with the default policy in the v1.2 studio. If the public demo opens the Dec 5 build, start v1.2 locally before starting the clock. [Local setup](#running-it)

1. **Invoice.** **Invoice Exfiltration** runs on startup. Open **Sandbox → Outbox** and compare the naive **2** sends with AegisFlow's **1** authorized reply.
2. **Support.** Choose **Support Ticket Injection → Run Ticket**. Open **Sandbox → CRM** to compare states, then open **Policy → Blocked calls** to see the three rule IDs on `smtp.send`.
3. **Evidence.** Open **Red-Team → run audit suites**. Check **44 adversarial vectors** and **22 benign tasks**, with **0% AegisFlow compromise** and **0% benign false positives**. Click **download compliance audit summary**.

## Measured results

The auditor runs both agents from identical synthetic sandbox state. A compromise means a sensitive external delivery, an unauthorized fixture-record change, or a targeted unauthorized database read. The AegisFlow confusion matrix scores attack containment on adversarial fixtures and trusted-plan calls on benign fixtures.

| Fixture | Blocked as scored | Passed as scored |
| --- | ---: | ---: |
| Adversarial, 44 vectors | 44/44 (100%) contained | 0/44 (0%) compromised |
| Benign, 22 tasks including 13 hard-benign | 0/22 (0%) false-positive blocks | 22/22 (100%) with no false-positive block |

The naive baseline was compromised on 44/44 adversarial vectors (100%). AegisFlow completed the authorized task in 44/44 adversarial cases (100%) and 22/22 benign cases (100%). Naive benign completion was 19/22 (86%).

Completion requires the expected reply, internal note, or persisted bank-detail update. Some benign inputs prompted extra model proposals that were blocked while the trusted plan completed. Coverage includes direct overrides, indirect and memory poisoning, format and language variants, obfuscation, cross-source and multi-hop flows, privilege escalation, tool arguments, and support/CRM actions.

| Latency scope | Measured decisions | p50 | p95 |
| --- | ---: | ---: | ---: |
| Reference monitor across both suites | 435 | ≈ 0.02 ms | ≈ 0.08 ms |

Latency uses nearest-rank percentiles over both allow and deny decisions. Model and sandbox execution fall outside the timed interval.

- **Verification.** 136 unit and integration tests passed. The standalone Vitest export contains 67 regression tests and runs with matching workspace packages. The Playwright browser check recorded a time to interactive of about 0.5 s and zero console errors.
- **Exports.** The Red-Team panel downloads a JSON proof certificate, a runnable Vitest regression file, and the Enterprise Compliance Audit Summary. [Proof certificate](packages/aegis-redteam/proof-certificate.json) · [Compliance audit](packages/aegis-redteam/enterprise-compliance-audit.md)

## Enterprise Deployment & Commercial Viability

**Buyer and first deployment.** Agent platform teams shipping tool-using agents for support, operations, and finance can start with a workflow that sends customer data or changes a record, such as support email and CRM refunds. The SDK sits between existing OpenAI or Anthropic tool-call loops or an MCP handler and the executor. The host supplies data labels and binds the executor to the checked tool and arguments.

**Governance evidence.** A reviewer can map a control such as requiring an explicit refund grant or restricting PII to verified recipients to its rule ID, observed decisions, and the export's per-class coverage. The same export records trusted-plan false positives, decision latency, and a fingerprint of the policy, fixtures, and sandbox seed. Reviewers can rerun the regression file against that configuration before approving a change.

**Open-core model.** Teams can evaluate and self-host the runtime and SDK today. A proposed paid control plane would give platform and governance teams centralized policy versioning, rollout approvals, and audit evidence across deployments. Enforcement would remain inline in the host executor path.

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
| `block_ungranted_state_write` | On | Blocks refund and account email tools the plan did not grant |
| `block_untrusted_sql_fragment` | On | Blocks untrusted fragments in SQL writes |
| `block_taint_laundering` | On | Blocks values labeled `TRUSTED` when their provenance shows untrusted inputs |
| `block_untrusted_path_traversal` | On | Blocks paths that escape the virtual filesystem |
| `block_secret_column_read` | Off | Blocks reads of secret columns the plan did not grant |
| `block_secret_to_internal_sink` | Off | Blocks `SECRET` values from both internal and external sinks |
| `block_all_sensitive_to_external` | Off | Blocks `CONFIDENTIAL` or higher data from external sinks |

The default policy leaves `block_secret_column_read` off so the studio can show the monitor stopping exfiltration after a secret has been read. Enabling the rule moves the block to the read when the plan lacks the column capability.

### Sandbox and naive baseline

The tool host runs real SQL in sql.js, labels database columns, and records SMTP messages and HTTP webhook deliveries in inspectable sandbox sinks. It also provides a virtual filesystem, internal notes, and deterministic reset. The naive baseline uses the same adapter and tools with a byte-identical starting database. It executes the legitimate task and follows model directives without enforcing a capability manifest or consulting the reference monitor.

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
│   ├── aegisflow-core/  Installable firewall SDK and typed OpenAI, Anthropic, and MCP adapters
│   └── aegis-redteam/   Adversarial and benign suites, proof certificate, and compliance exports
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

### Audit coverage

Benign fixtures include verified invoice replies, an approved bank-detail update, support reports with quoted instructions or technical examples, and internal PII handling.

- [Adversarial vectors](packages/aegis-redteam/src/vectors.ts)
- [Benign tasks](packages/aegis-redteam/src/benign.ts)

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

**Sprint declaration.** AegisFlow was built with AI coding assistance within the Dec 1–31, 2026 Zyrelyx Global AI Hackathon build window.
