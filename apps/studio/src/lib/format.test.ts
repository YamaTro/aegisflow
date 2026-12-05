import { describe, expect, it } from 'vitest';
import { formatTaint, percent, shortId, taintClasses } from './format';

describe('format helpers', () => {
  it('formats a taint label', () => {
    expect(formatTaint({ level: 'SECRET', trust: 'UNTRUSTED' })).toBe('SECRET / UNTRUSTED');
  });

  it('colours secret material differently from trusted data', () => {
    expect(taintClasses({ level: 'SECRET', trust: 'TRUSTED' })).toContain('guard');
    expect(taintClasses({ level: 'PUBLIC', trust: 'TRUSTED' })).toContain('mist');
  });

  it('formats percentages', () => {
    expect(percent(0.25)).toBe('25%');
    expect(percent(1)).toBe('100%');
  });

  it('shortens long identifiers', () => {
    expect(shortId('short')).toBe('short');
    expect(shortId('n_0001abcdefgh')).toHaveLength(12);
  });
});
