import { exec } from 'child_process';

import { Router } from 'express';

export const diagnosticsRouter = Router();

// ---------------------------------------------------------------------------
// PLANT #2 — Command injection (target: Semgrep OSS)
//
// User-controlled `host` is concatenated straight into a shell command and
// run via child_process.exec. A request like
//   GET /diagnostics/ping?host=localhost;rm -rf /
// would execute the trailing command. Semgrep's command-injection / tainted
// child_process rules flag this.
//
// Remediation (see SECURITY-DEMO.md): use execFile with an argument array and
// validate `host` against an allowlist / hostname regex.
// ---------------------------------------------------------------------------
diagnosticsRouter.get('/ping', (req, res) => {
  const host = req.query.host;

  exec('ping -c 1 ' + host, (error, stdout, stderr) => {
    if (error) {
      res.status(500).json({ error: stderr });
      return;
    }
    res.json({ output: stdout });
  });
});
