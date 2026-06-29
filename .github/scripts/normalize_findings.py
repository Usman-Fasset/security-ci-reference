#!/usr/bin/env python3
"""Normalize raw scanner JSON into Siege Engine finding records (NDJSON).

Reads whichever tool reports are present and emits one finding per line,
validated-shape against schema/finding.schema.json. This is what the
(non-blocking) deep scan produces for Company Brain ingestion.

Usage:
  normalize_findings.py --out findings.ndjson \
    [--gitleaks gitleaks.json] [--semgrep semgrep.json] \
    [--osv osv.json] [--trivy trivy.json]

Context (repo/branch/commit/run_url) is read from GITHUB_* env vars.
"""
import argparse
import hashlib
import json
import os
from datetime import datetime, timezone

SCHEMA_VERSION = "1.0"
GATE = "security"
STATUS = "open"  # deep scan is non-blocking: detections are "open", not "blocking"


def ctx():
    repo = os.environ.get("GITHUB_REPOSITORY", "local/local")
    sha = os.environ.get("GITHUB_SHA", "0" * 40)
    ref = os.environ.get("DEEP_SCAN_BRANCH") or os.environ.get("GITHUB_REF_NAME", "local")
    server = os.environ.get("GITHUB_SERVER_URL", "https://github.com")
    run_id = os.environ.get("GITHUB_RUN_ID")
    run_url = f"{server}/{repo}/actions/runs/{run_id}" if run_id else None
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return repo, sha, ref, run_url, now


def fp(*parts):
    return hashlib.sha256("|".join(str(p) for p in parts).encode()).hexdigest()[:32]


def load(path):
    if not path or not os.path.exists(path) or os.path.getsize(path) == 0:
        return None
    with open(path) as fh:
        try:
            return json.load(fh)
        except json.JSONDecodeError:
            return None


def base(repo, sha, ref, run_url, now, **extra):
    rec = {
        "schema_version": SCHEMA_VERSION,
        "gate": GATE,
        "status": STATUS,
        "repo": repo,
        "branch": ref,
        "commit": sha,
        "pr": None,
        "run_url": run_url,
        "detected_at": now,
    }
    rec.update(extra)
    return rec


def from_gitleaks(data, c):
    out = []
    for f in data or []:
        rule = f.get("RuleID", "secret")
        path = f.get("File", "")
        line = f.get("StartLine")
        rec = base(*c, tool="gitleaks", rule=rule, severity="high",
                   title=f"Hardcoded secret: {rule}",
                   fingerprint=fp(GATE, "gitleaks", rule, path),
                   remediation="Remove from source, rotate the credential, read from env/secret manager.")
        loc = {"file": path}
        if isinstance(line, int):
            loc["start_line"] = line
        rec["location"] = loc
        out.append(rec)
    return out


SEMGREP_SEV = {"ERROR": "high", "WARNING": "medium", "INFO": "info"}


def from_semgrep(data, c):
    out = []
    for r in (data or {}).get("results", []):
        rule = r.get("check_id", "semgrep")
        path = r.get("path", "")
        line = r.get("start", {}).get("line")
        sev = SEMGREP_SEV.get(r.get("extra", {}).get("severity", "INFO"), "info")
        msg = (r.get("extra", {}).get("message", "") or rule).strip().split("\n")[0][:160]
        rec = base(*c, tool="semgrep", rule=rule, severity=sev, title=msg,
                   fingerprint=fp(GATE, "semgrep", rule, path))
        loc = {"file": path}
        if isinstance(line, int):
            loc["start_line"] = line
        rec["location"] = loc
        out.append(rec)
    return out


OSV_SEV = {"CRITICAL": "critical", "HIGH": "high", "MODERATE": "medium", "LOW": "low"}


def from_osv(data, c):
    out = []
    for result in (data or {}).get("results", []):
        for pkg in result.get("packages", []):
            p = pkg["package"]
            for v in pkg.get("vulnerabilities", []):
                sev = OSV_SEV.get(v.get("database_specific", {}).get("severity", ""), "info")
                fixed = None
                for aff in v.get("affected", []):
                    for rng in aff.get("ranges", []):
                        for ev in rng.get("events", []):
                            if "fixed" in ev:
                                fixed = ev["fixed"]
                rec = base(*c, tool="osv-scanner", rule=v["id"], severity=sev,
                           title=f"{p['name']} {v['id']}",
                           fingerprint=fp(GATE, "osv-scanner", v["id"], p["name"]),
                           remediation=(f"Upgrade {p['name']} to {fixed}." if fixed else None))
                rec["package"] = {
                    "ecosystem": p.get("ecosystem", "npm"),
                    "name": p["name"],
                    "version": p["version"],
                    "fixed_version": fixed,
                }
                out.append(rec)
    return out


TRIVY_SEV = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium",
             "LOW": "low", "UNKNOWN": "info"}


def from_trivy(data, c):
    out = []
    for r in (data or {}).get("Results", []):
        tgt = r.get("Target", "")
        for v in r.get("Vulnerabilities", []) or []:
            sev = TRIVY_SEV.get(v.get("Severity", "UNKNOWN"), "info")
            rec = base(*c, tool="trivy", rule=v.get("VulnerabilityID", "vuln"), severity=sev,
                       title=v.get("Title") or f"{v.get('PkgName')} {v.get('VulnerabilityID')}",
                       fingerprint=fp(GATE, "trivy", v.get("VulnerabilityID"), v.get("PkgName")),
                       remediation=(f"Upgrade to {v['FixedVersion']}." if v.get("FixedVersion") else None))
            rec["package"] = {
                "ecosystem": r.get("Type", "unknown"),
                "name": v.get("PkgName", ""),
                "version": v.get("InstalledVersion", ""),
                "fixed_version": v.get("FixedVersion"),
            }
            out.append(rec)
        for m in r.get("Misconfigurations", []) or []:
            sev = TRIVY_SEV.get(m.get("Severity", "UNKNOWN"), "info")
            line = m.get("CauseMetadata", {}).get("StartLine")
            rec = base(*c, tool="trivy", rule=m.get("ID", "misconfig"), severity=sev,
                       title=m.get("Title", "misconfiguration"),
                       fingerprint=fp(GATE, "trivy", m.get("ID"), tgt),
                       remediation=m.get("Resolution"))
            loc = {"file": tgt}
            if isinstance(line, int):
                loc["start_line"] = line
            rec["location"] = loc
            out.append(rec)
        for s in r.get("Secrets", []) or []:
            sev = TRIVY_SEV.get(s.get("Severity", "UNKNOWN"), "info")
            line = s.get("StartLine")
            rec = base(*c, tool="trivy", rule=s.get("RuleID", "secret"), severity=sev,
                       title=f"Secret: {s.get('Title') or s.get('RuleID')}",
                       fingerprint=fp(GATE, "trivy-secret", s.get("RuleID"), tgt))
            loc = {"file": tgt}
            if isinstance(line, int):
                loc["start_line"] = line
            rec["location"] = loc
            out.append(rec)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--gitleaks")
    ap.add_argument("--semgrep")
    ap.add_argument("--osv")
    ap.add_argument("--trivy")
    args = ap.parse_args()

    c = ctx()
    findings = []
    findings += from_gitleaks(load(args.gitleaks), c)
    findings += from_semgrep(load(args.semgrep), c)
    findings += from_osv(load(args.osv), c)
    findings += from_trivy(load(args.trivy), c)

    with open(args.out, "w") as fh:
        for rec in findings:
            fh.write(json.dumps({k: v for k, v in rec.items() if v is not None}) + "\n")

    by_tool = {}
    for rec in findings:
        by_tool[rec["tool"]] = by_tool.get(rec["tool"], 0) + 1
    print(f"normalized {len(findings)} findings -> {args.out}")
    for tool, n in sorted(by_tool.items()):
        print(f"  {tool}: {n}")


if __name__ == "__main__":
    main()
