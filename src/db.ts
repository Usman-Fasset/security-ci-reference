// Minimal mock DB layer. Stands in for a real driver (pg, mysql2, …) so the
// repo stays dependency-light while still exercising the SQL-injection rule.

export interface QueryResult {
  rows: unknown[];
}

export const db = {
  async query(sql: string): Promise<QueryResult> {
    // A real driver would send `sql` to the database here.
    return { rows: [], ...{ _sql: sql } };
  },
};
