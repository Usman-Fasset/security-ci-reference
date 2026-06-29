import { Router } from 'express';

import { db } from '../db.js';

export const usersRouter = Router();

// REMEDIATED: parameterised query. The SQL text is a constant and `id` is
// bound as a value, so request input never becomes part of the statement.
usersRouter.get('/:id', async (req, res) => {
  const { id } = req.params;

  const result = await db.query('SELECT * FROM users WHERE id = $1', [id]);

  res.json(result.rows);
});
