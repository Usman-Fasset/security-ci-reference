// ---------------------------------------------------------------------------
// PLANT #1 — Hardcoded secrets (target: Gitleaks)
//
// These are intentionally committed credentials used to prove the secret
// scanner fires. They are NOT real:
//   - AKIAIOSFODNN7EXAMPLE is AWS's published documentation example key.
//   - The GitHub token below is a pattern-valid but fabricated value.
//
// Remediation (see SECURITY-DEMO.md): read these from process.env and rotate.
// ---------------------------------------------------------------------------

// NOTE: AWS's literal documentation key (AKIAIOSFODNN7EXAMPLE) is allowlisted
// by Gitleaks' default config as a known false positive, so it does NOT fire.
// We use a pattern-equivalent fabricated key so the aws-access-token rule
// actually triggers. (Lesson documented in SECURITY-DEMO.md.)
export const awsConfig = {
  region: 'us-east-1',
  accessKeyId: 'AKIA5XYZ7QPLM2NRTU4V',
  secretAccessKey: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYzNvT3qLpRk2',
};

// Pattern-valid GitHub personal access token (fabricated).
export const githubToken = 'ghp_R8nT2vQ7xZ1aB4cD6eF9gH3jK5mN0pQ7sUvW';
