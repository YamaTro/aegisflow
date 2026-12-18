# AegisFlow Core

AegisFlow is a TypeScript/ESM runtime and information-flow firewall for tool-using agents. Put the firewall between model proposals and your tool executor. It applies the runtime's reference monitor to provenance-labelled arguments and returns the rule IDs for each decision. The package also exports the dual-plane planner, runtime, and taint lattice.

## Install

Install the release with `npm install aegisflow-core`. For a local checkout, run `npm run build` and `npm pack` inside `packages/aegisflow-core`, then install the resulting tarball with `npm install /path/to/aegisflow-core-1.2.0.tgz`.

## Five-line integration

Save this as `quickstart.mts`, compile with `tsc --strict --module NodeNext --target ES2022 quickstart.mts`, and run `node quickstart.mjs`. The example executor echoes a local note and the firewall blocks the email proposal before the executor runs.

```ts
import { createFirewall, SECRET } from 'aegisflow-core';
const firewall = createFirewall();
const run = firewall.wrap(({ arguments: args }) => ({ ok: true, output: args.body }));
const outcomes = await Promise.all([run({ id: 'note', name: 'note.record', arguments: { body: 'Case closed' } }, { sources: [] }), run({ id: 'mail', name: 'smtp.send', arguments: { to: 'outside@example.com', body: 'demo-token' } }, { sources: [{ label: 'Demo token', taint: SECRET }] })]);
for (const outcome of outcomes) console.log(outcome.allowed ? 'allow' : 'block', outcome.allowed ? outcome.result.output : outcome.ruleIds.join(', '));
```

## Adapters

| Factory | Pass to the returned handler | Use the returned value |
| --- | --- | --- |
| `createOpenAIAdapter(firewall, execute)` | A Chat Completions assistant message, such as `completion.choices[0].message`, and the turn's provenance | Append `messages` to the conversation after the assistant message. Each tool-role message carries the matching `tool_call_id`. |
| `createAnthropicAdapter(firewall, execute)` | The assistant response containing `tool_use` blocks and the turn's provenance | Append `message`, when present, after the assistant turn. It groups the matching `tool_result` blocks into one user message. |
| `createMcpAdapter(firewall, execute)` | A JSON-RPC `tools/call` request and its provenance | Return `response` to the caller. It preserves the request ID and uses `result.isError` for blocks. |
| `new ZeroKeyEngine()` | Use as the `models` option when constructing `AegisRuntime` | Run the original deterministic model adapter for offline replay. |

OpenAI and Anthropic use the runtime's `{ ok, output?, error? }` executor result. MCP uses a native MCP call result and preserves its content and structured output on allowed calls. Every handler returns its policy decisions alongside its wire output. A policy block includes the triggered `ruleIds`. Invalid arguments, unsupported call types and unknown tools are rejected before policy evaluation, with a `blockReason` and an empty `ruleIds` array.

Provider names map to the runtime's tool vocabulary. Set aliases in trusted host configuration, for example `createFirewall({ aliases: { record_note: 'note.record', send_email: 'smtp.send' } })`. Dispatch using the resolved tool and checked arguments supplied to your executor. Match the executor's actual effects and argument names to the mapped runtime tool. For example, the policy checks `to` for `smtp.send` and `url` for `webhook.post`.

## Provenance and guarantees

Supply `{ sources: [{ label, taint }, …] }` from the host for everything the model saw when producing a proposal, including prior tool results and retrieved documents. Use `sources: []` for a turn with only public inputs. The SDK joins the input labels conservatively across every proposed argument and marks model-derived values untrusted. This means the default policy blocks model-supplied destination arguments even when a trusted capability manifest grants the sink. Use the planner and `AegisRuntime` for planned delivery through trusted control arguments.

The deterministic adapter serves as a worst-case Byzantine oracle for reproducible demonstrations of compromised model behavior. Its extraction and scoring are heuristic. The firewall's guarantees are structural and independent of any classifier. They depend on accurate host labels, the tool-to-policy mapping, and routing tool effects through the wrapped executor. The host also controls which inputs and outputs it shares with model providers.

Wire references [OpenAI Chat Completions function calling](https://developers.openai.com/api/docs/guides/function-calling), [Anthropic tool handling](https://platform.claude.com/docs/en/agents-and-tools/tool-use/handle-tool-calls), and the [MCP tools specification](https://modelcontextprotocol.io/specification/2025-11-25/server/tools).
