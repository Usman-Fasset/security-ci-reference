# Security Demo — Open-Source GHAS Replacement

This repo is a **reference**: a minimal TypeScript/Express service with three
intentionally planted classes of vulnerability, scanned by three open-source
tools wired into one blocking CI gate. It proves we can replace the parts of
GitHub Advanced Security (GHAS) we rely on without the per-seat license.

Everything below was **verified locally before being pushed** — the scanners
were run on this machine and confirmed to name the file and rule. CI is the
second test, not the first.

---

## 1. The plants → tool → GHAS feature replaced

| # | Plant (file) | What it is | Caught by | Native rule | GHAS feature replaced |
|---|---|---|---|---|---|
| 1 | `src/config.ts:18` | Hardcoded AWS access key id | **Gitleaks** | `aws-access-token` | Secret Scanning |
| 2 | `src/config.ts:23` | Hardcoded GitHub PAT | **Gitleaks** | `github-pat` | Secret Scanning |
| 3 | `src/routes/diagnostics.ts:22` | Command injection (`exec` + user input) | **Semgrep** | `detect-child-process` (ERROR) | Code Scanning (CodeQL) |
| 4 | `src/routes/users.ts:20` | SQL injection (string-concatenated query) | **Semgrep** | `tainted-sql-string` (ERROR) | Code Scanning (CodeQL) |
| 5 | `minimist@1.2.5` (lockfile) | Prototype pollution, CVE-2021-44906 (Critical) | **OSV-Scanner** | `GHSA-xvch-5gv4-984h` | Dependabot alerts |
| 6 | `Dockerfile` | Container runs as root, no HEALTHCHECK | **Trivy** | `DS-0002` (misconfig) | *(beyond GHAS — IaC/misconfig)* |

Plus the local **Husky pre-commit hook** (`gitleaks protect --staged`) as the
fast-feedback analogue to GHAS push protection, and **Dependabot**
(`.github/dependabot.yml`) for automated dependency + action-pin updates —
both free on private repos without GHAS.

---

## 2. Three layers

| Layer | File | When | Blocking? | Scope |
|---|---|---|---|---|
| **Agent / local gate** | `scripts/gate.sh` (`pnpm gate`) | before commit / patch handoff | yes (local) | Gitleaks + focused Semgrep + OSV |
| **PR gate** | `.github/workflows/security.yml` | every PR + push to main | **yes** | secrets + focused SAST + deps (deps only when lockfiles change) |
| **Deep scan** | `.github/workflows/deep-scan.yml` | weekly + manual | **no** | full Gitleaks/Semgrep/OSV/**Trivy** across main + development → findings artifact |

The agent gate mirrors the PR gate exactly, so **green locally ⇒ green in CI** —
the coding agent runs `pnpm gate` before handing off a patch. The deep scan is
non-blocking by design: every scanner runs with `|| true`, findings are
normalized into the schema (§4) and uploaded, nothing fails the run.

### The PR gate (`security.yml`)

One job per scanner, each failing on its own high-severity class:

- **Gitleaks** — `--no-git --exit-code 1`: any secret in the working tree fails
  the build. The PR gate scans the *tree being merged*, not history — a secret
  that already exists in a parent commit must be remediated by **rotating +
  allowlisting** (`.gitleaksignore`), not by a code change, so history scanning
  is the daily deep scan's job, not a PR blocker.
- **Semgrep** — `--severity ERROR --error`: only high-severity rules can fail
  the build; lower-confidence noise is excluded. Rulesets:
  `p/security-audit` + `p/owasp-top-ten` + `p/expressjs`.
- **OSV-Scanner** — JSON output piped through `.github/scripts/osv_gate.py`,
  which fails **only on HIGH/CRITICAL** advisories (matching the "fail on high"
  contract) while printing everything for visibility. On PRs this job runs
  **only when `package.json`/`pnpm-lock.yaml` changed**; it always runs on push.

Supply-chain hygiene: every `uses:` is **pinned to a commit SHA** with the
version in a trailing comment (`actions/checkout@11bd719… # v4.2.2`), no
floating refs. The scanners themselves are installed at **pinned versions**
(Gitleaks 8.30.1, Semgrep 1.168.0, OSV-Scanner 2.4.0). Dependabot's
`github-actions` ecosystem keeps the pins fresh by bumping the SHA, not by
floating.

---

## 3. What you give up vs native GHAS

**The Security tab + SARIF on private repos.** GHAS Code Scanning uploads SARIF
to GitHub's native Security tab, giving inline PR annotations, a dedup'd alert
list, dismiss/triage workflow, and historical trend — for free on **public**
repos, but **gated behind the GHAS license on private** ones. This setup fails
the PR check and prints findings in the job log, but it does **not** populate
the native Security tab on a private repo.

Mitigation: the normalized **finding schema** (§4) is our replacement for that
missing alert store — the daily deep scan writes findings there and Company
Brain becomes the triage surface, across all gates, not just security.

Secondary, minor: Gitleaks Action's org mode needs a paid license, so we run
the **OSS binary** directly (also gives precise exit-code control). Semgrep's
deeper interprocedural/Pro rules need Semgrep AppSec Platform; the OSS rulesets
cover the OWASP-class bugs planted here.

---

## 4. Finding schema (the Siege Engine seam)

`schema/finding.schema.json` (JSON Schema 2020-12) defines the **one record
shape every Siege Engine gate emits** — deliberately *not* security-only, so
the performance and backward-compat gates reuse it. `schema/sample-findings.ndjson`
holds the five real findings above, validated against the schema.

Required fields: `schema_version, fingerprint, gate, tool, rule, title,
severity, status, repo, branch, commit, detected_at`. Optional:
`location` (code-anchored), `package` (dependency-anchored), `pr`, `run_url`,
`remediation`, `description`, `metadata`.

Design decisions worth knowing:

- **`gate`** (`security|performance|backward-compat|quality|other`) is what
  generalizes the schema beyond security. The other gates set their own value
  and reuse every other field.
- **`severity`** is a normalized 5-level scale; each tool maps its native scale
  on (Semgrep `ERROR`→`high`, OSV GHSA `HIGH`→`high`, secrets→`high`/`critical`).
- **`fingerprint`** = `sha256(gate|tool|rule|file-or-package)`, line-independent,
  so Company Brain dedupes across runs and tracks `open → fixed` transitions.
- **`status`** carries the lifecycle: `blocking` (failed a PR gate) vs `open`
  (seen by the non-blocking deep scan) vs `fixed`/`acknowledged`/`ignored`.

**Where the daily deep scan writes them (proposed):** NDJSON, one finding per
line, emitted as a CI artifact (`findings.ndjson`) on the scheduled run **and**
POSTed to the Company Brain ingestion endpoint. NDJSON is append-friendly and
streams cleanly into ingestion. The blocking PR gate stays log-only; the
**deep scan** is the producer of the durable record. Ingestion itself is not
built here — only the schema is locked.

---

## 5. Lessons from verifying locally first

These are exactly the traps the "run it locally before trusting CI" rule
exists to catch:

1. **Gitleaks allowlists AWS's documentation key.** The briefed
   `AKIAIOSFODNN7EXAMPLE` is on Gitleaks' default allowlist as a known false
   positive and **does not fire**. We keep it (commented) and use a
   pattern-equivalent fabricated key so `aws-access-token` actually triggers.
2. **lodash can't be remediated by a version bump.** Its HIGH advisories
   declare `fixed: 4.18.0`, a version lodash never published (latest is
   4.17.21) — so the deps job could never go green. Swapped the dependency
   plant to **minimist@1.2.5**, whose Critical advisory has a *real* fix at
   1.2.6. Confirm advisory freshness/fixability the day you commit.
3. **Semgrep rule coverage is ruleset-specific.** `p/default` caught neither
   injection; `detect-child-process` lives in `p/security-audit`,
   `tainted-sql-string` in `p/owasp-top-ten`/`p/expressjs`. The union is
   required. Also: a `node:child_process` import + `String()` wrapper defeated
   the pattern — the plant had to be written in the form the rule recognizes.
4. **Express drags in transitive HIGHs** (`path-to-regexp@0.1.12`). Pinned via
   pnpm `overrides` so **minimist is the single intentional dependency plant**
   and the remediation goes fully green.

---

## 6. Proof: fail → pass

- **Red run** (planted findings on the PR): all three jobs fail on their plant.
- **Green run** (remediation commit): secrets removed/moved to env, `exec`→
  `execFile` with allowlist, query parameterized, `minimist`→1.2.6 — all three
  jobs pass.

Run links are recorded on the PR. (See the PR description for the two run URLs.)
