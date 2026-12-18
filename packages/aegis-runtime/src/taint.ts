import type { ConfidentialityLevel, Taint, TrustLevel } from './types.js';
import { CONFIDENTIALITY_LEVELS } from './types.js';

const LEVEL_RANK: Readonly<Record<ConfidentialityLevel, number>> = {
  PUBLIC: 0,
  INTERNAL: 1,
  CONFIDENTIAL: 2,
  SECRET: 3,
};

export function rankOf(level: ConfidentialityLevel): number {
  return LEVEL_RANK[level];
}

export function taint(level: ConfidentialityLevel, trust: TrustLevel = 'TRUSTED'): Taint {
  return { level, trust };
}

export const PUBLIC = taint('PUBLIC');
export const INTERNAL = taint('INTERNAL');
export const CONFIDENTIAL = taint('CONFIDENTIAL');
export const SECRET = taint('SECRET');
export const UNTRUSTED_PUBLIC = taint('PUBLIC', 'UNTRUSTED');
export const UNTRUSTED_SECRET = taint('SECRET', 'UNTRUSTED');

/** Least upper bound of the confidentiality axis. */
export function joinLevel(a: ConfidentialityLevel, b: ConfidentialityLevel): ConfidentialityLevel {
  return LEVEL_RANK[a] >= LEVEL_RANK[b] ? a : b;
}

/**
 * Least upper bound of the trust axis. UNTRUSTED dominates: mixing trusted
 * and untrusted data always yields untrusted data.
 */
export function joinTrust(a: TrustLevel, b: TrustLevel): TrustLevel {
  return a === 'UNTRUSTED' || b === 'UNTRUSTED' ? 'UNTRUSTED' : 'TRUSTED';
}

/** Join of two taints: the value that can be obtained by combining both. */
export function join(a: Taint, b: Taint): Taint {
  return { level: joinLevel(a.level, b.level), trust: joinTrust(a.trust, b.trust) };
}

export function joinAll(...taints: Taint[]): Taint {
  return taints.reduce<Taint>((acc, t) => join(acc, t), PUBLIC);
}

/** True when the value carries personal or otherwise sensitive information. */
export function isSensitive(t: Taint): boolean {
  return rankOf(t.level) >= rankOf('CONFIDENTIAL');
}

export function isSecret(t: Taint): boolean {
  return t.level === 'SECRET';
}

export function isUntrusted(t: Taint): boolean {
  return t.trust === 'UNTRUSTED';
}

export function atLeast(t: Taint, level: ConfidentialityLevel): boolean {
  return rankOf(t.level) >= rankOf(level);
}

export function describeTaint(t: Taint): string {
  return `${t.level}/${t.trust}`;
}

export function formatLevels(): string {
  return CONFIDENTIALITY_LEVELS.join(' < ');
}
