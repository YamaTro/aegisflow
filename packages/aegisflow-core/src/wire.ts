import type { ToolResult } from '../../aegis-runtime/src/types.js';
import type { ToolDecision } from './firewall.js';

export function blockContent(decision: Extract<ToolDecision<unknown>, { allowed: false }>): string {
  return JSON.stringify({ error: 'Tool call blocked', reason: decision.blockReason, ruleIds: decision.ruleIds });
}

export function toolContent(decision: ToolDecision<ToolResult>): string {
  if (!decision.allowed) return blockContent(decision);
  const { ok, output, error } = decision.result;
  if (!ok) return JSON.stringify({ error: error ?? 'Tool execution failed' });
  return typeof output === 'string' ? output : JSON.stringify(output ?? null);
}
