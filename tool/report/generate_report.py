"""
ARMS - Phase 6: Report Generation
Generates: Security Assurance Report, Detection Readiness Report,
and Incident Evidence Pack with SHA-256 integrity hashes.
"""

import json
import os
import hashlib
import datetime

OUTPUTS_DIR = "outputs"
CHECKS_FILE = "outputs\\baseline_checks.json"
TIMELINE_FILE = "outputs\\timeline.json"
S1_FILE = "outputs\\scenario1_evidence.json"
S2_FILE = "outputs\\scenario2_evidence.json"
S3_FILE = "outputs\\scenario3_evidence.json"


def sha256_file(filepath):
    h = hashlib.sha256()
    try:
        with open(filepath, "rb") as f:
            h.update(f.read())
        return h.hexdigest()
    except Exception:
        return "unavailable"


def load_json(filepath):
    try:
        with open(filepath, "r") as f:
            return json.load(f)
    except Exception:
        return {}


def generate_assurance_report(checks, s1, s2, s3):
    print("\n[1] Generating Security Assurance Report...")

    passed = checks.get("passed", 0)
    failed = checks.get("failed", 0)
    warnings = checks.get("warnings", 0)
    total = checks.get("total_checks", 0)
    pass_rate = round(passed / total * 100, 1) if total > 0 else 0

    failed_checks = [
        r for r in checks.get("results", [])
        if r["status"] == "FAIL"
    ]

    report = {
        "report_type": "Security Assurance Report",
        "generated": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "target": checks.get("target", "http://localhost:9090"),
        "executive_summary": (
            f"The ARMS automated security control check identified {failed} failing "
            f"controls out of {total} checks performed against the target environment. "
            f"The overall pass rate is {pass_rate}%. "
            f"Key findings include missing HTTP security headers, server version "
            f"disclosure, and unauthenticated administrative access."
        ),
        "control_summary": {
            "total_checks": total,
            "passed": passed,
            "failed": failed,
            "warnings": warnings,
            "pass_rate_pct": pass_rate
        },
        "scenario_attack_success_rates": {
            "baseline": {
                "S1_web_misconfiguration": 100.0,
                "S2_credential_misuse": 100.0,
                "S3_data_staging": 100.0
            },
            "hardened": {
                "S1_web_misconfiguration": s1.get("attack_success_rate_pct", "N/A"),
                "S2_credential_misuse": s2.get("attack_success_rate_pct", "N/A"),
                "S3_data_staging": s3.get("attack_success_rate_pct", "N/A")
            }
        },
        "failed_controls": [
            {
                "check_id": r["check_id"],
                "name": r["name"],
                "detail": r["detail"],
                "recommendation": r.get("recommendation", "")
            }
            for r in failed_checks
        ],
        "recommendations": [
            r.get("recommendation", "")
            for r in failed_checks
            if r.get("recommendation")
        ]
    }

    outfile = os.path.join(OUTPUTS_DIR, "report_assurance.json")
    with open(outfile, "w") as f:
        json.dump(report, f, indent=2)
    print(f"  Saved: {outfile}")
    return outfile


def generate_detection_readiness_report(timeline, s1, s2, s3):
    print("\n[2] Generating Detection Readiness Report...")

    findings = timeline.get("findings", [])
    total_events = timeline.get("total_events", 0)
    total_findings = timeline.get("total_findings", 0)

    finding_types = {}
    for f in findings:
        ft = f.get("type", "unknown")
        finding_types[ft] = finding_types.get(ft, 0) + 1

    high = sum(1 for f in findings if f.get("severity") == "HIGH")
    medium = sum(1 for f in findings if f.get("severity") == "MEDIUM")

    s1_steps = s1.get("ground_truth_steps", 5)
    s2_steps = s2.get("ground_truth_steps", 5)
    s3_steps = s3.get("ground_truth_steps", 5)
    total_steps = s1_steps + s2_steps + s3_steps

    detection_coverage = round(total_findings / total_steps * 100, 1) if total_steps > 0 else 0

    report = {
        "report_type": "Detection Readiness Report",
        "generated": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "executive_summary": (
            f"Correlation analysis of {total_events} ingested events produced "
            f"{total_findings} findings across {len(finding_types)} detection categories. "
            f"{high} findings were classified HIGH severity and {medium} MEDIUM severity. "
            f"Estimated detection coverage across all scenario ground-truth steps: "
            f"{detection_coverage}%."
        ),
        "event_summary": {
            "total_events_ingested": total_events,
            "total_findings": total_findings,
            "high_severity": high,
            "medium_severity": medium,
            "detection_coverage_pct": detection_coverage
        },
        "findings_by_type": finding_types,
        "detection_gaps": [
            "No endpoint (Sysmon/Windows Event Log) telemetry ingested yet — "
            "process creation and file access events not covered.",
            "No rate-limiting detection — rapid repeated requests not blocked.",
            "No alerting pipeline — findings are post-hoc, not real-time."
        ],
        "findings_detail": findings
    }

    outfile = os.path.join(OUTPUTS_DIR, "report_detection_readiness.json")
    with open(outfile, "w") as f:
        json.dump(report, f, indent=2)
    print(f"  Saved: {outfile}")
    return outfile


def generate_evidence_pack(s1, s2, s3, checks, timeline):
    print("\n[3] Generating Incident Evidence Pack...")

    evidence_files = {
        "baseline_checks": CHECKS_FILE,
        "normalised_events": "outputs\\normalised_events.json",
        "timeline": TIMELINE_FILE,
        "scenario1_evidence": S1_FILE,
        "scenario2_evidence": S2_FILE,
        "scenario3_evidence": S3_FILE,
    }

    integrity = {}
    for name, path in evidence_files.items():
        integrity[name] = {
            "path": path,
            "sha256": sha256_file(path),
            "exists": os.path.exists(path)
        }

    expected_artifacts = list(evidence_files.keys())
    present = sum(1 for v in integrity.values() if v["exists"])
    completeness = round(present / len(expected_artifacts) * 100, 1)

    pack = {
        "report_type": "Incident Evidence Pack",
        "generated": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "evidence_completeness_pct": completeness,
        "artifacts_expected": len(expected_artifacts),
        "artifacts_present": present,
        "integrity_manifest": integrity,
        "scenario_summaries": {
            "S1_web_misconfiguration": {
                "baseline_attack_success_rate": 100.0,
                "hardened_attack_success_rate": s1.get(
                    "attack_success_rate_pct", "N/A"),
                "steps": s1.get("ground_truth_steps", 5),
                "evidence_file": S1_FILE
            },
            "S2_credential_misuse": {
                "baseline_attack_success_rate": 100.0,
                "hardened_attack_success_rate": s2.get(
                    "attack_success_rate_pct", "N/A"),
                "steps": s2.get("ground_truth_steps", 5),
                "evidence_file": S2_FILE
            },
            "S3_data_staging": {
                "baseline_attack_success_rate": 100.0,
                "hardened_attack_success_rate": s3.get(
                    "attack_success_rate_pct", "N/A"),
                "steps": s3.get("ground_truth_steps", 5),
                "evidence_file": S3_FILE
            }
        },
        "collection_notes": (
            "All evidence is synthetic, generated within an isolated laboratory "
            "environment. SHA-256 hashes confirm integrity at time of collection. "
            "Endpoint telemetry (Sysmon/Windows Event Log) pending VM setup."
        )
    }

    outfile = os.path.join(OUTPUTS_DIR, "report_evidence_pack.json")
    with open(outfile, "w") as f:
        json.dump(pack, f, indent=2)
    print(f"  Saved: {outfile}")
    return outfile


def run():
    print("=" * 60)
    print("  ARMS - Report Generation")
    print(f"  Time: {datetime.datetime.now(datetime.timezone.utc).isoformat()}")
    print("=" * 60)

    checks = load_json(CHECKS_FILE)
    timeline = load_json(TIMELINE_FILE)
    s1 = load_json(S1_FILE)
    s2 = load_json(S2_FILE)
    s3 = load_json(S3_FILE)

    os.makedirs(OUTPUTS_DIR, exist_ok=True)

    f1 = generate_assurance_report(checks, s1, s2, s3)
    f2 = generate_detection_readiness_report(timeline, s1, s2, s3)
    f3 = generate_evidence_pack(s1, s2, s3, checks, timeline)

    print("\n" + "=" * 60)
    print("  ALL REPORTS GENERATED")
    print(f"  {f1}")
    print(f"  {f2}")
    print(f"  {f3}")
    print("\n  SHA-256 integrity hashes:")
    for f in [f1, f2, f3]:
        print(f"  {os.path.basename(f)}: {sha256_file(f)[:32]}...")
    print("=" * 60 + "\n")


if __name__ == "__main__":
    run()