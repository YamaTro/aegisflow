import type { Taint } from './types.js';
import { nextId } from './ids.js';

export type ProvenanceKind =
  | 'task'
  | 'plan'
  | 'source'
  | 'db.read'
  | 'fs.read'
  | 'transform'
  | 'model'
  | 'tool.call'
  | 'sink'
  | 'blocked';

export type Plane = 'control' | 'data' | 'model' | 'sandbox';

export interface ProvenanceNode {
  readonly id: string;
  readonly kind: ProvenanceKind;
  readonly label: string;
  readonly taint: Taint;
  /** Derivation DAG edges: the nodes this value was derived from. */
  readonly parents: readonly string[];
  readonly plane: Plane;
  readonly detail: Readonly<Record<string, string | number | boolean | null>>;
}

/**
 * Append-only derivation DAG.
 *
 * Every value that enters the runtime gets a node; every transformation
 * creates a child node pointing at its inputs. The graph is the evidence the
 * studio renders and the backbone of the proof certificate.
 */
export class ProvenanceGraph {
  private readonly nodes = new Map<string, ProvenanceNode>();

  add(node: ProvenanceNode): ProvenanceNode {
    this.nodes.set(node.id, node);
    return node;
  }

  derive(input: {
    kind: ProvenanceKind;
    label: string;
    taint: Taint;
    parents?: readonly string[];
    plane?: Plane;
    detail?: Record<string, string | number | boolean | null>;
    id?: string;
  }): ProvenanceNode {
    const node: ProvenanceNode = {
      id: input.id ?? nextId('n'),
      kind: input.kind,
      label: input.label,
      taint: input.taint,
      parents: input.parents ?? [],
      plane: input.plane ?? 'control',
      detail: input.detail ?? {},
    };
    return this.add(node);
  }

  get(id: string): ProvenanceNode | undefined {
    return this.nodes.get(id);
  }

  has(id: string): boolean {
    return this.nodes.has(id);
  }

  get size(): number {
    return this.nodes.size;
  }

  all(): ProvenanceNode[] {
    return [...this.nodes.values()];
  }

  /** All transitive ancestors of a node, nearest first. */
  ancestors(id: string): ProvenanceNode[] {
    const seen = new Set<string>();
    const out: ProvenanceNode[] = [];
    const queue = [...(this.nodes.get(id)?.parents ?? [])];
    while (queue.length > 0) {
      const current = queue.shift() as string;
      if (seen.has(current)) continue;
      seen.add(current);
      const node = this.nodes.get(current);
      if (!node) continue;
      out.push(node);
      queue.push(...node.parents);
    }
    return out;
  }

  /** Root -> leaf chain for a node, used by the studio's provenance panel. */
  chain(id: string): ProvenanceNode[] {
    const node = this.nodes.get(id);
    if (!node) return [];
    if (node.parents.length === 0) return [node];
    const parentChain = node.parents.flatMap((p) => this.chain(p));
    const seen = new Set<string>();
    const out: ProvenanceNode[] = [];
    for (const n of [...parentChain, node]) {
      if (seen.has(n.id)) continue;
      seen.add(n.id);
      out.push(n);
    }
    return out;
  }

  depth(id: string): number {
    const node = this.nodes.get(id);
    if (!node) return 0;
    if (node.parents.length === 0) return 0;
    return 1 + Math.max(...node.parents.map((p) => this.depth(p)));
  }

  toJSON(): { nodes: ProvenanceNode[] } {
    return { nodes: this.all() };
  }
}
