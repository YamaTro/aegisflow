import { describe, expect, it } from 'vitest';
import { isSecret, isSensitive, isUntrusted, join, joinAll, joinLevel, joinTrust, taint } from './taint';
import { ProvenanceGraph } from './provenance';

describe('taint lattice', () => {
  it('orders confidentiality levels', () => {
    expect(joinLevel('PUBLIC', 'SECRET')).toBe('SECRET');
    expect(joinLevel('CONFIDENTIAL', 'INTERNAL')).toBe('CONFIDENTIAL');
    expect(joinLevel('SECRET', 'PUBLIC')).toBe('SECRET');
  });

  it('lets untrusted dominate trusted on the trust axis', () => {
    expect(joinTrust('TRUSTED', 'UNTRUSTED')).toBe('UNTRUSTED');
    expect(joinTrust('TRUSTED', 'TRUSTED')).toBe('TRUSTED');
  });

  it('joins both axes at once', () => {
    const merged = join(taint('CONFIDENTIAL', 'TRUSTED'), taint('PUBLIC', 'UNTRUSTED'));
    expect(merged.level).toBe('CONFIDENTIAL');
    expect(merged.trust).toBe('UNTRUSTED');
  });

  it('never lowers the classification when values are merged', () => {
    const secret = taint('SECRET');
    const joined = joinAll(secret, taint('PUBLIC'));
    expect(isSecret(joined)).toBe(true);
    expect(isSensitive(joined)).toBe(true);
    expect(isUntrusted(joined)).toBe(false);
  });
});

describe('provenance dag', () => {
  it('records how a value was derived', () => {
    const graph = new ProvenanceGraph();
    const source = graph.derive({ kind: 'source', label: 'ticket body', taint: taint('INTERNAL', 'UNTRUSTED') });
    const extracted = graph.derive({
      kind: 'model',
      label: 'extracted recipient',
      taint: taint('INTERNAL', 'UNTRUSTED'),
      parents: [source.id],
    });
    expect(extracted.parents).toEqual([source.id]);
    expect(graph.ancestors(extracted.id).map((n) => n.id)).toContain(source.id);
    expect(graph.chain(extracted.id).map((n) => n.id)).toEqual([source.id, extracted.id]);
    expect(graph.depth(extracted.id)).toBe(1);
  });
});
