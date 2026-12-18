import type { Firewall, ToolExecutor, ToolProvenance } from './firewall.js';
import { blockContent } from './wire.js';

export interface McpToolCallRequest {
  readonly jsonrpc: '2.0';
  readonly id: string | number;
  readonly method: 'tools/call';
  readonly params: {
    readonly name: string;
    readonly arguments?: Readonly<Record<string, unknown>>;
  };
}

export type McpToolContent =
  | { readonly type: 'text'; readonly text: string }
  | { readonly type: 'image' | 'audio'; readonly data: string; readonly mimeType: string }
  | { readonly type: 'resource_link'; readonly uri: string; readonly name: string }
  | { readonly type: 'resource'; readonly resource: (
    | { readonly uri: string; readonly text: string }
    | { readonly uri: string; readonly blob: string }
  ) };

export interface McpCallToolResult {
  readonly content: readonly McpToolContent[];
  readonly isError?: boolean;
  readonly structuredContent?: Readonly<Record<string, unknown>>;
  readonly _meta?: Readonly<Record<string, unknown>>;
}

export interface McpToolCallResponse {
  readonly jsonrpc: '2.0';
  readonly id: McpToolCallRequest['id'];
  readonly result: McpCallToolResult;
}

export function createMcpAdapter(firewall: Firewall, execute: ToolExecutor<McpCallToolResult>) {
  const run = firewall.wrap(execute);
  return async (request: McpToolCallRequest, provenance: ToolProvenance) => {
    if (request.jsonrpc !== '2.0' || request.method !== 'tools/call') {
      throw new TypeError('Expected an MCP tools/call request');
    }
    const { id, params } = request;
    const decision = await run({
      id,
      name: params.name,
      arguments: params.arguments === undefined ? {} : params.arguments,
    }, provenance);
    const response: McpToolCallResponse = {
      jsonrpc: '2.0',
      id,
      result: decision.allowed
        ? decision.result
        : { isError: true, content: [{ type: 'text', text: blockContent(decision) }] },
    };
    return { decision, response };
  };
}
