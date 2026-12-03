"""
ARMS - Phase 6: Report Generation
Generates: Security Assurance Report, Detection Readiness Report,
and Incident Evidence Pack with SHA-256 integrity hashes.
"""

import json
import os
import hashlib
import datetime
from pathlib import Path

LAB_MODE = os.environ.get("ARMS_LAB_MODE", "hardened").lower()
OUTPUTS_DIR = Path(os.environ.get("ARMS_OUTPUT_DIR", f"outputs/{LAB_MODE}"))
CHECKS_FILE = OUTPUTS_DIR / "checks.json"
TIMELINE_FILE = OUTPUTS_DIR / "timeline.json"
S1_FILE = OUTPUTS_DIR / "scenario1_evidence.json"
S2_FILE = OUTPUTS_DIR / "scenario2_evidence.json"
S3_FILE = OUTPUTS_DIR / "scenario3_evidence.json"


def sha256_file(filepath):
    h = hashlib.sha256()
    try:
        with open(filepath, "rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return "unavailable"


def load_json(filepath):
    with open(filepath, "r", encoding="utf-8") as f:
        return json.load(f)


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
    failed_names = ", ".join(r.get("name", r.get("check_id", "unknown")) for r in failed_checks)
    finding_sentence = f"Failing checks: {failed_names}." if failed_names else "No failing checks were recorded."

    report = {
        "report_type": "Security Assurance Report",
        "configuration": LAB_MODE,
        "generated": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "target": checks.get("target", "http://localhost:9090"),
        "executive_summary": (
            f"The ARMS automated security control check identified {failed} failing "
            f"{'check' if failed == 1 else 'checks'} out of {total} performed against the target environment. "
            f"The overall pass rate is {pass_rate}%. {finding_sentence}"
        ),
        "control_summary": {
            "total_checks": total,
            "passed": passed,
            "failed": failed,
            "warnings": warnings,
            "pass_rate_pct": pass_rate
        },
        "scenario_attack_success_rates": {
            "S1_web_misconfiguration": s1.get("attack_success_rate_pct"),
            "S2_credential_misuse": s2.get("attack_success_rate_pct"),
            "S3_data_staging": s3.get("attack_success_rate_pct"),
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

    outfile = OUTPUTS_DIR / "report_assurance.json"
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

    sources = {event.get("source") for event in timeline.get("timeline", [])}
    endpoint_ingested = bool(sources & {"sysmon", "security_log"})
    gaps = [
        "No application-layer rate limiting; repeated requests can be detected after the event but are not blocked.",
        "No live alerting pipeline; findings are produced after log collection.",
    ]
    if not endpoint_ingested:
        gaps.insert(0, "No Sysmon or Windows Security events were ingested in this run.")

    report = {
        "report_type": "Detection Readiness Report",
        "configuration": LAB_MODE,
        "generated": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "executive_summary": (
            f"Correlation analysis of {total_events} ingested events produced "
            f"{total_findings} findings across {len(finding_types)} detection categories. "
            f"{high} findings were classified HIGH severity and {medium} MEDIUM severity. "
            "Step-level detection coverage is not inferred from the number of findings."
        ),
        "event_summary": {
            "total_events_ingested": total_events,
            "total_findings": total_findings,
            "high_severity": high,
            "medium_severity": medium,
            "detection_coverage_pct": None,
            "coverage_note": "Requires a verified mapping of each ground-truth step to observed evidence."
        },
        "findings_by_type": finding_types,
        "detection_gaps": gaps,
        "findings_detail": findings
    }

    outfile = OUTPUTS_DIR / "report_detection_readiness.json"
    with open(outfile, "w") as f:
        json.dump(report, f, indent=2)
    print(f"  Saved: {outfile}")
    return outfile


def generate_evidence_pack(s1, s2, s3, checks, timeline):
    print("\n[3] Generating Incident Evidence Pack...")

    evidence_files = {
        "baseline_checks": CHECKS_FILE,
        "normalised_events": OUTPUTS_DIR / "normalised_events.json",
        "timeline": TIMELINE_FILE,
        "scenario1_evidence": S1_FILE,
        "scenario2_evidence": S2_FILE,
        "scenario3_evidence": S3_FILE,
    }

    integrity = {}
    for name, path in evidence_files.items():
        integrity[name] = {
            "path": str(path),
            "sha256": sha256_file(path),
            "exists": os.path.exists(path)
        }

    expected_artifacts = list(evidence_files.keys())
    present = sum(1 for v in integrity.values() if v["exists"])
    file_presence = round(present / len(expected_artifacts) * 100, 1)
    sources = {event.get("source") for event in timeline.get("timeline", [])}
    endpoint_ingested = bool(sources & {"sysmon", "security_log"})

    pack = {
        "report_type": "Incident Evidence Pack",
        "configuration": LAB_MODE,
        "generated": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "file_presence_pct": file_presence,
        "artifacts_expected": len(expected_artifacts),
        "artifacts_present": present,
        "integrity_manifest": integrity,
        "scenario_summaries": {
            "S1_web_misconfiguration": {
                "attack_success_rate_pct": s1.get("attack_success_rate_pct"),
                "steps": s1.get("ground_truth_steps", 5),
                "evidence_file": str(S1_FILE)
            },
            "S2_credential_misuse": {
                "attack_success_rate_pct": s2.get("attack_success_rate_pct"),
                "steps": s2.get("ground_truth_steps", 5),
                "evidence_file": str(S2_FILE)
            },
            "S3_data_staging": {
                "attack_success_rate_pct": s3.get("attack_success_rate_pct"),
                "steps": s3.get("ground_truth_steps", 5),
                "evidence_file": str(S3_FILE)
            }
        },
        "collection_notes": (
            "Evidence files were generated in an isolated laboratory. The manifest hashes "
            "the input files at report generation time. "
            + ("Endpoint events were ingested; attribution to scenario steps requires timestamp matching."
               if endpoint_ingested else "No endpoint events were ingested in this run.")
        )
    }

    outfile = OUTPUTS_DIR / "report_evidence_pack.json"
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

    OUTPUTS_DIR.mkdir(parents=True, exist_ok=True)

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
