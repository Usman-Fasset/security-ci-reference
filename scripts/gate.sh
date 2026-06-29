#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# Agent / local security gate.
#
# Runs the same three checks as the CI PR gate, but locally, so a developer or
# a coding agent can run it BEFORE committing or handing off a patch:
#   1. Gitleaks    — secrets in the working tree
#   2. Semgrep     — focused high-severity SAST (command/SQL injection, …)
#   3. OSV-Scanner — HIGH/CRITICAL dependency advisories
#
# Exits non-zero if any check fails, so it can be chained (pnpm gate && git commit).
# Mirrors .github/workflows/security.yml on purpose: green here ⇒ green in CI.
# ---------------------------------------------------------------------------
set -uo pipefail

cd "$(dirname "$0")/.."
ROOT="$(pwd)"
FAILED=()

require() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "✗ $1 not installed. Install: $2"
    FAILED+=("$1 (not installed)")
    return 1
  fi
}

echo "── 1/3 Gitleaks · secrets ──────────────────────────────────"
if require gitleaks "brew install gitleaks"; then
  if gitleaks detect --source . --no-git --redact --verbose --exit-code 1; then
    echo "✓ no secrets"
  else
    FAILED+=("gitleaks")
  fi
fi

echo "── 2/3 Semgrep · SAST ──────────────────────────────────────"
if require semgrep "brew install semgrep"; then
  if semgrep scan \
      --config p/security-audit \
      --config p/owasp-top-ten \
      --config p/expressjs \
      --severity ERROR --error --metrics off --quiet \
      src/; then
    echo "✓ no high-severity SAST findings"
  else
    FAILED+=("semgrep")
  fi
fi

echo "── 3/3 OSV-Scanner · dependencies ──────────────────────────"
if require osv-scanner "brew install osv-scanner"; then
  osv-scanner --lockfile pnpm-lock.yaml --format json --output "$ROOT/.osv.json" >/dev/null 2>&1 || true
  if python3 .github/scripts/osv_gate.py "$ROOT/.osv.json"; then
    :
  else
    FAILED+=("osv-scanner")
  fi
  rm -f "$ROOT/.osv.json"
fi

echo "────────────────────────────────────────────────────────────"
if [ ${#FAILED[@]} -eq 0 ]; then
  echo "✅ gate passed — safe to commit / hand off"
  exit 0
fi
echo "❌ gate failed: ${FAILED[*]}"
echo "   Fix the findings above before committing or handing off."
exit 1
