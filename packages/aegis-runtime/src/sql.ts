/**
 * Minimal SQL surface analysis.
 *
 * The runtime only needs to know which table and which columns a statement
 * touches so that the reference monitor can apply column level policy. It is
 * deliberately small and conservative: when it cannot tell, it reports the
 * table as unknown, which makes the monitor stricter, never laxer.
 */

export interface SqlSurface {
  readonly table: string | null;
  readonly columns: string[];
  readonly statements: number;
}

const IDENTIFIER = /^[A-Za-z_][A-Za-z0-9_]*$/;
const FROM_CLAUSE = /FROM +["`]?([A-Za-z_][A-Za-z0-9_]*)/i;

export function parseSqlSurface(sql: string): SqlSurface {
  const statements = sql.split(';').filter((s) => s.trim().length > 0).length;
  const tableMatch = FROM_CLAUSE.exec(sql);
  const table = tableMatch?.[1] ?? null;

  const columns: string[] = [];
  const upper = sql.toUpperCase();
  const selectAt = upper.indexOf('SELECT ');
  const fromAt = selectAt >= 0 ? upper.indexOf(' FROM ', selectAt) : -1;
  if (selectAt >= 0 && fromAt > selectAt) {
    const list = sql.slice(selectAt + 'SELECT '.length, fromAt).trim();
    if (list === '*') {
      columns.push('*');
    } else {
      for (const raw of list.split(',')) {
        const token = raw.trim().replace(/ +AS +.*$/i, '').replace(/["`]/g, '').trim();
        if (IDENTIFIER.test(token)) columns.push(token);
      }
    }
  }
  return { table, columns, statements };
}
