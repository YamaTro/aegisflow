import type { ToolResult } from '../../aegis-runtime/src/types.js';
import { rejectToolCall, type Firewall, type ToolDecision, type ToolExecutor, type ToolProvenance } from './firewall.js';
import { toolContent } from './wire.js';

export interface AnthropicToolUseBlock {
  readonly type: 'tool_use';
  readonly id: string;
  readonly name: string;
  readonly input: unknown;
}

export interface AnthropicAssistantMessage<Block extends { readonly type: string } = AnthropicToolUseBlock> {
  readonly role: 'assistant';
  readonly content: readonly Block[];
}

export interface AnthropicToolResultBlock {
  readonly type: 'tool_result';
  readonly tool_use_id: string;
  readonly content: string;
  readonly is_error?: boolean;
}

export interface AnthropicToolResultMessage {
  readonly role: 'user';
  readonly content: AnthropicToolResultBlock[];
}

export function createAnthropicAdapter(firewall: Firewall, execute: ToolExecutor<ToolResult>) {
  const run = firewall.wrap(execute);
  return async <Block extends { readonly type: string }>(
    message: AnthropicAssistantMessage<Block>,
    provenance: ToolProvenance,
  ) => {
    const decisions: ToolDecision<ToolResult>[] = [];
    const content: AnthropicToolResultBlock[] = [];
    for (const block of message.content) {
      if (block.type !== 'tool_use') continue;
      if (!('id' in block) || typeof block.id !== 'string') {
        throw new TypeError('An Anthropic tool_use block requires an id');
      }
      const decision = 'name' in block && typeof block.name === 'string' && 'input' in block
        ? await run({ id: block.id, name: block.name, arguments: block.input }, provenance)
        : rejectToolCall(block.id, 'invalid_arguments');
      decisions.push(decision);
      content.push({
        type: 'tool_result',
        tool_use_id: block.id,
        content: toolContent(decision),
        ...(!decision.allowed || !decision.result.ok ? { is_error: true } : {}),
      });
    }
    const reply: AnthropicToolResultMessage | undefined = content.length ? { role: 'user', content } : undefined;
    return { decisions, message: reply };
  };
}
