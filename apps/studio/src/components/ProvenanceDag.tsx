import { useMemo, useState } from 'react';
import type { AuditEntry, ProvenanceGraph, ProvenanceNode } from '@aegis/runtime';
import { formatTaint } from '../lib/format';
import { RuleIds } from './RuleIds';

interface Placed {
  readonly node: ProvenanceNode;
  readonly x: number;
  readonly y: number;
  readonly width: number;
  readonly height: number;
}

const LAYER: Record<string, number> = {
  task: 0,
  plan: 0,
  source: 0,
  'db.read': 0,
  'fs.read': 0,
  transform: 1,
  model: 1,
  'tool.call': 2,
  sink: 3,
  blocked: 3,
};

function layout(nodes: ProvenanceNode[]): { placed: Placed[]; width: number; height: number } {
  const columns = new Map<number, ProvenanceNode[]>();
  for (const node of nodes) {
    const layer = LAYER[node.kind] ?? 2;
    const bucket = columns.get(layer) ?? [];
    bucket.push(node);
    columns.set(layer, bucket);
  }
  const placed: Placed[] = [];
  let maxRows = 0;
  for (const [layer, bucket] of [...columns.entries()].sort((a, b) => a[0] - b[0])) {
    maxRows = Math.max(maxRows, bucket.length);
    bucket.forEach((node, index) => {
      placed.push({
        node,
        x: 24 + layer * 250,
        y: 28 + index * 74,
        width: 210,
        height: 54,
      });
    });
  }
  const width = 24 + ((columns.size || 1) * 250) + 40;
  const height = 28 + maxRows * 74 + 30;
  return { placed, width, height };
}

function nodeTone(node: ProvenanceNode): string {
  if (node.kind === 'blocked') return 'stroke-guard-500 fill-guard-500/15 text-guard-400';
  if (node.taint.level === 'SECRET') return 'stroke-guard-500/60 fill-ink-850 text-guard-400';
  if (node.taint.trust === 'UNTRUSTED') return 'stroke-signal-500/60 fill-ink-850 text-signal-400';
  if (node.taint.level === 'CONFIDENTIAL') return 'stroke-warn-500/50 fill-ink-850 text-warn-500';
  return 'stroke-ink-600 fill-ink-850 text-mist-300';
}

export function ProvenanceDag(props: { graph: ProvenanceGraph; audit: readonly AuditEntry[]; side: 'naive' | 'aegis' }) {
  const [focus, setFocus] = useState<string | null>(null);
  const nodes = useMemo(() => props.graph.all(), [props.graph]);
  const { placed, width, height } = useMemo(() => layout(nodes), [nodes]);
  const byId = useMemo(() => new Map(placed.map((item) => [item.node.id, item])), [placed]);

  const chain = useMemo(() => {
    if (!focus) return null;
    const ids = new Set<string>([focus]);
    const node = props.graph.get(focus);
    if (node) for (const ancestor of props.graph.ancestors(focus)) ids.add(ancestor.id);
    for (const other of nodes) {
      if (props.graph.ancestors(other.id).some((ancestor) => ancestor.id === focus)) ids.add(other.id);
    }
    return ids;
  }, [focus, nodes, props.graph]);

  const rulesFor = (nodeId: string | null): string[] => {
    if (!nodeId) return [];
    const entry = props.audit.find((item) => item.nodeIds.includes(nodeId) && !item.allowed);
    return entry?.ruleIds ?? [];
  };
  const focusedRules = rulesFor(focus);

  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="border-b border-ink-700 bg-ink-850 px-3 py-2 text-[10px] text-mist-400">
        <span className="text-mist-300">Provenance &amp; taint DAG</span> &mdash; click any call to trace
        source taint &rarr; transformation &rarr; sink
        {focus ? (
          <button
            type="button"
            className="ml-2 rounded border border-ink-600 bg-ink-800 px-1.5 py-px text-mist-300"
            onClick={() => setFocus(null)}
          >
            clear
          </button>
        ) : null}
      </div>
      <div className="min-h-0 flex-1 overflow-auto bg-ink-950">
        <svg width={width} height={height} className="block">
          {placed.map((item) =>
            item.node.parents.map((parentId) => {
              const parent = byId.get(parentId);
              if (!parent) return null;
              const x1 = parent.x + parent.width;
              const y1 = parent.y + parent.height / 2;
              const x2 = item.x;
              const y2 = item.y + item.height / 2;
              const mid = (x1 + x2) / 2;
              const active = chain ? chain.has(item.node.id) && chain.has(parentId) : false;
              return (
                <path
                  key={parentId + item.node.id}
                  d={'M ' + x1 + ' ' + y1 + ' C ' + mid + ' ' + y1 + ', ' + mid + ' ' + y2 + ', ' + x2 + ' ' + y2}
                  fill="none"
                  stroke={active ? '#38bdf8' : '#2a3446'}
                  strokeWidth={active ? 1.6 : 1}
                  opacity={chain && !active ? 0.25 : 1}
                />
              );
            }),
          )}
          {placed.map((item) => {
            const dimmed = chain ? !chain.has(item.node.id) : false;
            const ruleCount = rulesFor(item.node.id).length;
            return (
              <g
                key={item.node.id}
                opacity={dimmed ? 0.3 : 1}
                onClick={() => setFocus(focus === item.node.id ? null : item.node.id)}
                style={{ cursor: 'pointer' }}
              >
                <rect
                  x={item.x}
                  y={item.y}
                  width={item.width}
                  height={item.height}
                  rx={6}
                  className={nodeTone(item.node)}
                  strokeWidth={focus === item.node.id ? 2 : 1}
                />
                <text x={item.x + 9} y={item.y + 19} className="fill-mist-200 text-[11px]">
                  {item.node.label.length > 30 ? item.node.label.slice(0, 29) + '...' : item.node.label}
                </text>
                <text x={item.x + 9} y={item.y + 36} className="fill-mist-500 text-[9px]">
                  {item.node.kind} &middot; {formatTaint(item.node.taint)}
                </text>
                {item.node.kind === 'blocked' ? (
                  <text x={item.x + 9} y={item.y + 48} className="fill-guard-400 text-[9px]">
                    {ruleCount} {ruleCount === 1 ? 'rule' : 'rules'} triggered
                  </text>
                ) : null}
              </g>
            );
          })}
        </svg>
      </div>
      {focus ? (
        <div className="border-t border-ink-700 bg-ink-900 px-3 py-2 text-[10px]">
          <p className="text-mist-300">
            chain:{' '}
            {props.graph
              .chain(focus)
              .map((node) => node.label)
              .join('  ->  ')}
          </p>
          {focusedRules.length > 0 ? <RuleIds ids={focusedRules} /> : null}
        </div>
      ) : null}
    </div>
  );
}
