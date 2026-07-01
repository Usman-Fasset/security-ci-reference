#!/usr/bin/env python3
"""Diff current findings against a baseline and report only what THIS change added.

Only findings whose fingerprint is NOT in the baseline are surfaced and can block.
Pre-existing findings are counted but never block — so a repo with a big backlog
can adopt the gate without red-walling every PR. Emits a Markdown summary suitable
for $GITHUB_STEP_SUMMARY (the "what needs to change" report on the PR).

Usage:
  diff_baseline.py --current findings.ndjson [--baseline .security/baseline.ndjson]
                   [--mode report|block] [--summary "$GITHUB_STEP_SUMMARY"]
                   [--new-out new-findings.ndjson]
"""
import argparse
import json
import os
import sys

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
BLOCKING = {"critical", "high"}


def load(path):
    out = []
    if path and os.path.exists(path):
        for line in open(path):
            line = line.strip()
            if line:
                out.append(json.loads(line))
    return out


def where(f):
    p = f.get("package")
    if p:
        return f"{p.get('name')}@{p.get('version')}"
    loc = f.get("location", {}) or {}
    if loc.get("file"):
        return loc["file"] + (f":{loc['start_line']}" if loc.get("start_line") else "")
    return ""


def fix(f):
    if f.get("remediation"):
        return f["remediation"]
    p = f.get("package") or {}
    if p.get("fixed_version"):
        return f"upgrade to {p['fixed_version']}"
    return "—"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--current", required=True)
    ap.add_argument("--baseline", default="")
    ap.add_argument("--mode", default="report", choices=["report", "block"])
    ap.add_argument("--summary", default="")
    ap.add_argument("--new-out", default="new-findings.ndjson")
    a = ap.parse_args()

    current = load(a.current)
    base_fps = {f.get("fingerprint") for f in load(a.baseline)} if a.baseline else set()
    new = [f for f in current if f.get("fingerprint") not in base_fps]
    new.sort(key=lambda f: SEV_ORDER.get(f.get("severity"), 9))
    pre = len(current) - len(new)

    with open(a.new_out, "w") as fh:
        for f in new:
            fh.write(json.dumps(f) + "\n")

    new_block = [f for f in new if f.get("severity") in BLOCKING]

    md = []
    if not new:
        md.append("## ✅ Security gate — no new findings")
        if pre:
            md.append(f"\n{pre} pre-existing finding(s) in the baseline (not blocking).")
    else:
        blocking_now = bool(new_block) and a.mode == "block"
        icon = "🔴" if blocking_now else "🟡"
        verb = "block this change" if blocking_now else "introduced by this change (reporting only)"
        md.append(f"## {icon} Security gate — {len(new)} new finding(s) {verb}")
        md.append("")
        md.append("| Severity | What | Where | Fix |")
        md.append("|---|---|---|---|")
        for f in new:
            md.append(
                f"| {f.get('severity', '?').upper()} | {f.get('rule', '')} | `{where(f)}` | {fix(f)} |"
            )
        if pre:
            md.append(f"\n_{pre} pre-existing finding(s) in baseline — not blocking._")
    out = "\n".join(md) + "\n"
    print(out)
    if a.summary:
        with open(a.summary, "a") as fh:
            fh.write(out)

    if a.mode == "block" and new_block:
        print(f"FAIL: {len(new_block)} new HIGH/CRITICAL finding(s) must be resolved.", file=sys.stderr)
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    main()
