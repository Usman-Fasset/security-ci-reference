# Rolling the security gate onto repos

The model: define the scan **once** (`.github/workflows/reusable-security.yml`) and
have each repo add a ~10-line caller (`examples/caller-security.yml`). No per-repo
copy-paste of scan logic.

Every run baseline-diffs its findings, so a repo with a large backlog can adopt the
gate **without red-walling every PR** — it reports/blocks only on *new* findings.

## Adoption is 3 phases per repo

1. **Report-only** — add the caller with `mode: report`. It never fails CI; it just
   posts a "what changed" summary on the PR and uploads findings. Zero disruption.
2. **Baseline** — take the first run's `findings.ndjson` (from the run artifacts),
   commit it as `.security/baseline.ndjson`. Everything existing is now "accepted";
   future runs only surface what's new.
3. **Block** — flip the caller to `mode: block`. Now a PR fails only if it introduces
   a *new* HIGH/CRITICAL finding. The backlog stays visible but non-blocking until
   it's burned down.

## Starting the pilot (3 repos)

Pick a spread of stacks so the per-stack config gets exercised — e.g.
**CashApp** (React Native), **one backend** (Node/TS or Ruby), **one library/tooling repo**.

For each:

1. Open a PR adding `.github/workflows/security.yml` (the caller), `mode: report`,
   `semgrep-config` tuned to that repo's languages.
2. Let it run on the PR. Check the **job summary** — it lists new findings with
   file/line and a fix. Confirm no false red.
3. Download the `security-findings` artifact, commit `findings.ndjson` as
   `.security/baseline.ndjson`.
4. Leave it in report-only for a few days; watch that new PRs only surface things
   the PR actually introduced.
5. Flip to `mode: block` once the team's comfortable.

Do **CashApp first** (we already have its findings) — but rotate the live secrets we
found *before* anyone treats its report as clean.

## What needs org access (flag to Eli)

Two steps need GitHub org-admin, which the pilot does **not**:

- **Central tooling repo** — for FassetIO repos to call the reusable workflow, it must
  live in a FassetIO repo (cross-owner private calls aren't allowed). Until then the
  pilot can point at this reference repo, or copy the `.github/scripts/*` in.
- **Required checks (policies)** — an org ruleset that *requires* the gate to pass
  before merge. That's the enforcement layer; workflows are the trigger layer.

The pilot (add a caller via PR, report-only) works today with just PR access — the
org pieces come after it's proven.
