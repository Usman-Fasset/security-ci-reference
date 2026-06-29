import { execFile } from 'child_process';

import { Router } from 'express';

export const diagnosticsRouter = Router();

// Allowlist-style validation: only plain hostnames/IPs are accepted.
const HOSTNAME = /^[a-zA-Z0-9.-]{1,253}$/;

// REMEDIATED: command injection fixed two ways —
//   1. execFile (no shell) with an argument array, so `host` is a single
//      argv entry and cannot break out into the command.
//   2. `host` is validated against a hostname allowlist before use.
diagnosticsRouter.get('/ping', (req, res) => {
  const host = String(req.query.host ?? '');

  if (!HOSTNAME.test(host)) {
    res.status(400).json({ error: 'invalid host' });
    return;
  }

  execFile('ping', ['-c', '1', host], (error, stdout, stderr) => {
    if (error) {
      res.status(500).json({ error: stderr });
      return;
    }
    res.json({ output: stdout });
  });
});
