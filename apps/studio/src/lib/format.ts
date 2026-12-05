export function formatTaint(taint: { level: string; trust: string }): string {
  return taint.level + ' / ' + taint.trust;
}

export function taintClasses(taint: { level: string; trust: string }): string {
  if (taint.level === 'SECRET') return 'text-guard-400 border-guard-500/40 bg-guard-500/10';
  if (taint.level === 'CONFIDENTIAL') return 'text-warn-500 border-warn-500/40 bg-warn-500/10';
  if (taint.trust === 'UNTRUSTED') return 'text-signal-400 border-signal-500/40 bg-signal-500/10';
  return 'text-mist-300 border-ink-600 bg-ink-800';
}

export function shortId(id: string): string {
  return id.length > 12 ? id.slice(0, 12) : id;
}

export function percent(value: number): string {
  return (value * 100).toFixed(0) + '%';
}
