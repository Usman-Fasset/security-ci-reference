import { Router } from 'express';

import { db } from '../db.js';

export const usersRouter = Router();

// ---------------------------------------------------------------------------
// PLANT #3 (supporting) — SQL injection via string concatenation (Semgrep OSS)
//
// `id` from the request path is interpolated directly into the SQL string.
// A request like  GET /users/1' OR '1'='1  reads every row. Semgrep's tainted
// SQL-string rules flag the formatted query reaching db.query().
//
// Remediation (see SECURITY-DEMO.md): use a parameterised query —
//   db.query('SELECT * FROM users WHERE id = $1', [id]).
// ---------------------------------------------------------------------------
usersRouter.get('/:id', async (req, res) => {
  const { id } = req.params;

  const query = `SELECT * FROM users WHERE id = '${id}'`;
  const result = await db.query(query);

  res.json(result.rows);
});
