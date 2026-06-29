// Minimal mock DB layer. Stands in for a real driver (pg, mysql2, …) so the
// repo stays dependency-light. query() takes a parameterised statement plus a
// values array, matching how real drivers separate SQL text from user data.

export interface QueryResult {
  rows: unknown[];
}

export const db = {
  async query(sql: string, params: unknown[] = []): Promise<QueryResult> {
    // A real driver would bind `params` to the placeholders in `sql` here.
    return { rows: [], ...{ _sql: sql, _params: params } };
  },
};
