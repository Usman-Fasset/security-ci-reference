# security-ci-reference

Reference repo proving we can replace the GitHub Advanced Security features we
use — secret scanning, code scanning, dependency alerts — with open-source
tools: **Gitleaks**, **Semgrep OSS**, **OSV-Scanner**, and **Trivy**.

A minimal TypeScript/Express service carries intentionally planted
vulnerabilities. Read **[SECURITY-DEMO.md](./SECURITY-DEMO.md)** for the full
GHAS-feature mapping, the finding schema, and what we give up.

> ⚠️ This repo contains **intentionally vulnerable code and fabricated
> credentials** for testing. Keep it separate from production code. The secrets
> are not real (AWS docs example + pattern-valid fakes).

## Three layers of defense

| Layer | When | Blocking? | What runs |
|---|---|---|---|
| **Agent / local gate** (`pnpm gate`) | before commit / patch handoff | yes (locally) | Gitleaks + focused Semgrep + OSV |
| **PR gate** (`security.yml`) | every PR + push to main | yes | secrets + focused SAST + deps (deps only when lockfiles change) |
| **Deep scan** (`deep-scan.yml`) | weekly + manual | **no** (reports only) | full Gitleaks/Semgrep/OSV/**Trivy** across main + development → findings artifact |

`pnpm gate` mirrors the PR gate, so **green locally ⇒ green in CI**. A coding
agent runs it before handing off a patch; the `.husky/pre-commit` hook runs the
fast secrets check on every commit.

## Layout

```
src/
  config.ts              # PLANT 1+2: hardcoded AWS key + GitHub PAT  (Gitleaks)
  routes/diagnostics.ts  # PLANT 3:   command injection               (Semgrep)
  routes/users.ts        # PLANT 4:   SQL injection                   (Semgrep)
package.json             # PLANT 5:   minimist@1.2.5 (CVE-2021-44906) (OSV)
Dockerfile               # PLANT 6:   runs as root, no HEALTHCHECK    (Trivy misconfig)
scripts/gate.sh          # agent / local gate (pnpm gate)
.github/workflows/security.yml      # Layer 2: blocking PR gate
.github/workflows/deep-scan.yml     # Layer 3: weekly non-blocking deep scan
.github/scripts/osv_gate.py         # fail-on-HIGH/CRITICAL gate for OSV
.github/scripts/normalize_findings.py  # tool output -> finding schema (NDJSON)
.github/dependabot.yml              # npm + github-actions update PRs
.husky/pre-commit                   # fast local gitleaks secret scan
schema/finding.schema.json          # Siege Engine normalized finding schema
schema/sample-findings.ndjson       # real findings, schema-validated
```

## Run the gate locally

```sh
pnpm install
brew install gitleaks semgrep osv-scanner trivy

pnpm gate          # gitleaks + semgrep + osv; non-zero exit on any finding
```

## Develop

```sh
pnpm install      # husky installs the pre-commit hook
pnpm typecheck
pnpm build
pnpm start
```
