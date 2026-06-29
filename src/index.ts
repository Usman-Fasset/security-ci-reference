import express from 'express';
import minimist from 'minimist';

import { diagnosticsRouter } from './routes/diagnostics.js';
import { usersRouter } from './routes/users.js';

// PLANT #4 (dependency) — minimist@1.2.5 carries CVE-2021-44906 (prototype
// pollution, Critical). Used here for CLI flag parsing so it is a real,
// reachable dependency. Remediation: bump to 1.2.6 (see SECURITY-DEMO.md).
const argv = minimist(process.argv.slice(2));

const app = express();
app.use(express.json());

app.get('/health', (_req, res) => {
  res.json({ status: 'ok' });
});

app.use('/users', usersRouter);
app.use('/diagnostics', diagnosticsRouter);

const port = Number(argv.port ?? process.env.PORT ?? 3000);
app.listen(port, () => {
  // eslint-disable-next-line no-console
  console.log(`security-ci-reference listening on :${port}`);
});

export { app };
