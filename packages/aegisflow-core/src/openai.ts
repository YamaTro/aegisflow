import type { ToolResult } from '../../aegis-runtime/src/types.js';
import { rejectToolCall, type Firewall, type ToolDecision, type ToolExecutor, type ToolProvenance } from './firewall.js';
import { toolContent } from './wire.js';

export interface OpenAIFunctionToolCall {
  readonly id: string;
  readonly type: 'function';
  readonly function: { readonly name: string; readonly arguments: string };
}

export interface OpenAIAssistantMessage {
  readonly role: 'assistant';
  readonly content?: string | null;
  readonly tool_calls?: readonly (OpenAIFunctionToolCall | {
    readonly id: string;
    readonly type: 'custom';
    readonly custom?: { readonly name: string; readonly input: string };
  })[];
}

export interface OpenAIToolMessage {
  readonly role: 'tool';
  readonly tool_call_id: string;
  readonly content: string;
}

function parseArguments(json: string): unknown {
  try {
    return JSON.parse(json);
  } catch {
    return undefined;
  }
}

export function createOpenAIAdapter(firewall: Firewall, execute: ToolExecutor<ToolResult>) {
  const run = firewall.wrap(execute);
  return async (message: OpenAIAssistantMessage, provenance: ToolProvenance) => {
    const decisions: ToolDecision<ToolResult>[] = [];
    const messages: OpenAIToolMessage[] = [];
    for (const call of message.tool_calls ?? []) {
      const decision = call.type === 'function'
        ? await run({
          id: call.id,
          name: call.function.name,
          arguments: parseArguments(call.function.arguments),
        }, provenance)
        : rejectToolCall(call.id, 'unsupported_call');
      decisions.push(decision);
      messages.push({ role: 'tool', tool_call_id: call.id, content: toolContent(decision) });
    }
    return { decisions, messages };
  };
}
