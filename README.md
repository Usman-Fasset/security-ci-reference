# security-ci-reference

Reference repo proving we can replace the GitHub Advanced Security features we
use — secret scanning, code scanning, dependency alerts — with open-source
tools in CI: **Gitleaks**, **Semgrep OSS**, and **OSV-Scanner**.

A minimal TypeScript/Express service carries three intentionally planted
classes of vulnerability. The `Security` workflow runs one scanner per job and
fails the PR on high-severity findings. Read **[SECURITY-DEMO.md](./SECURITY-DEMO.md)**
for the full GHAS-feature mapping, the finding schema, and what we give up.

> ⚠️ This repo contains **intentionally vulnerable code and fabricated
> credentials** for testing. Keep it separate from production code. The secrets
> are not real (AWS docs example + pattern-valid fakes).

## Layout

```
src/
  config.ts              # PLANT 1+2: hardcoded AWS key + GitHub PAT  (Gitleaks)
  routes/diagnostics.ts  # PLANT 3:   command injection               (Semgrep)
  routes/users.ts        # PLANT 4:   SQL injection                   (Semgrep)
package.json             # PLANT 5:   minimist@1.2.5 (CVE-2021-44906) (OSV)
.github/workflows/security.yml   # the blocking gate, one job per scanner
.github/scripts/osv_gate.py      # fail-on-HIGH/CRITICAL gate for OSV output
.github/dependabot.yml           # npm + github-actions update PRs
.husky/pre-commit                # local gitleaks secret scan
schema/finding.schema.json       # Siege Engine normalized finding schema
schema/sample-findings.ndjson    # the 5 real findings, schema-validated
```

## Run the scanners locally

```sh
pnpm install
brew install gitleaks semgrep osv-scanner

gitleaks detect --source . --redact --verbose --exit-code 1
semgrep scan --config p/security-audit --config p/owasp-top-ten --config p/expressjs --severity ERROR --error src/
osv-scanner --lockfile pnpm-lock.yaml --format json --output osv.json && python3 .github/scripts/osv_gate.py osv.json
```

## Develop

```sh
pnpm install      # husky installs the pre-commit hook
pnpm typecheck
pnpm build
pnpm start
```
