#!/usr/bin/env python3
"""Severity gate for OSV-Scanner JSON output.

osv-scanner exits non-zero on *any* advisory. This narrows the failing
condition to HIGH/CRITICAL (matching the workflow's "fail on high" contract),
while still printing every advisory for visibility.

Usage: osv_gate.py <osv.json>
"""
import json
import sys

BLOCKING = {"HIGH", "CRITICAL"}


def main(path: str) -> int:
    with open(path) as fh:
        data = json.load(fh)

    rows = []
    for result in data.get("results", []):
        for pkg in result.get("packages", []):
            p = pkg["package"]
            for vuln in pkg.get("vulnerabilities", []):
                severity = (
                    vuln.get("database_specific", {}).get("severity", "UNKNOWN")
                ).upper()
                rows.append(
                    (severity, f"{p['name']}@{p['version']}", vuln["id"])
                )

    if not rows:
        print("OSV-Scanner: no known vulnerabilities. ✅")
        return 0

    blocking = [r for r in rows if r[0] in BLOCKING]

    print(f"OSV-Scanner: {len(rows)} advisory(ies) found:\n")
    for severity, pkg, vuln_id in sorted(rows, reverse=True):
        mark = "❌" if severity in BLOCKING else "·"
        print(f"  {mark} {severity:<9} {pkg:<28} {vuln_id}")

    if blocking:
        print(
            f"\nFAIL: {len(blocking)} HIGH/CRITICAL advisory(ies) block this build."
        )
        return 1

    print("\nPASS: only sub-high advisories present (non-blocking).")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: osv_gate.py <osv.json>", file=sys.stderr)
        sys.exit(2)
    sys.exit(main(sys.argv[1]))
