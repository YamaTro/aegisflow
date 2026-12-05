/**
 * Deterministic identifier generation.
 *
 * Every run resets the counter so that two runs of the same scenario produce
 * byte-identical audit trails and proof certificates.
 */

const counters = new Map<string, number>();

export function nextId(prefix: string): string {
  const n = (counters.get(prefix) ?? 0) + 1;
  counters.set(prefix, n);
  return `${prefix}_${n.toString(36).padStart(4, '0')}`;
}

export function resetIds(): void {
  counters.clear();
}
