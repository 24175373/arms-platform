"""
ARMS - Phase 5: Event Correlation and Timeline Builder
Builds a unified investigation timeline from normalised events.
"""

import json
import os
import datetime

INPUT_FILE = "outputs\\normalised_events.json"
OUTPUT_FILE = "outputs\\timeline.json"

SUSPICIOUS_PATHS = ["/admin", "/admin/export"]
SUSPICIOUS_PATTERNS = [
    ("rapid_requests", lambda events: detect_rapid_requests(events)),
    ("admin_access", lambda events: detect_admin_access(events)),
    ("auth_failures", lambda events: detect_auth_failures(events)),
    ("bulk_download", lambda events: detect_bulk_download(events)),
]


def detect_rapid_requests(events):
    findings = []
    nginx = [e for e in events if e.get("source") == "nginx_access"]
    if len(nginx) >= 5:
        findings.append({
            "type": "rapid_requests",
            "detail": f"{len(nginx)} HTTP requests detected — potential automated access pattern",
            "severity": "MEDIUM"
        })
    return findings


def detect_admin_access(events):
    findings = []
    admin_hits = [e for e in events
                  if e.get("source") == "nginx_access"
                  and e.get("path", "").startswith("/admin")]
    for e in admin_hits:
        findings.append({
            "type": "admin_access",
            "detail": f"Admin path accessed: {e.get('path')} — status {e.get('status_code')} from {e.get('src_ip')}",
            "severity": "HIGH" if e.get("status_code") == 200 else "MEDIUM",
            "timestamp": e.get("timestamp_utc"),
            "src_ip": e.get("src_ip")
        })
    return findings


def detect_auth_failures(events):
    findings = []
    failures = [e for e in events
                if e.get("source") == "flask_app"
                and "Login failed" in e.get("message", "")]
    if failures:
        findings.append({
            "type": "auth_failures",
            "detail": f"{len(failures)} failed login attempt(s) detected",
            "severity": "HIGH" if len(failures) >= 3 else "MEDIUM",
            "count": len(failures)
        })
    return findings


def detect_bulk_download(events):
    findings = []
    downloads = [e for e in events
                 if e.get("source") == "nginx_access"
                 and "/documents/download/" in e.get("path", "")
                 and e.get("status_code") == 200]
    if len(downloads) >= 2:
        findings.append({
            "type": "bulk_download",
            "detail": f"{len(downloads)} document downloads in session — potential data staging",
            "severity": "HIGH",
            "count": len(downloads)
        })
    return findings


def build_timeline(events):
    sortable = []
    for e in events:
        ts = e.get("timestamp_utc") or e.get("timestamp_raw", "")
        sortable.append((ts, e))
    sortable.sort(key=lambda x: x[0])
    return [e for _, e in sortable]


def run():
    print("=" * 60)
    print("  ARMS - Event Correlation and Timeline Builder")
    print(f"  Time: {datetime.datetime.now(datetime.timezone.utc).isoformat()}")
    print("=" * 60)

    try:
        with open(INPUT_FILE, "r") as f:
            data = json.load(f)
    except FileNotFoundError:
        print(f"  [!] Input file not found: {INPUT_FILE}")
        print("  Run log_parser.py first.")
        return

    events = data.get("events", [])
    print(f"\n  Loaded {len(events)} events from {INPUT_FILE}")

    # Build timeline
    print("\n[1] Building unified timeline...")
    timeline = build_timeline(events)
    print(f"  Timeline built: {len(timeline)} events in chronological order")

    # Run correlation detections
    print("\n[2] Running correlation detections...")
    all_findings = []
    for name, detector in SUSPICIOUS_PATTERNS:
        findings = detector(events)
        if findings:
            print(f"  [!] {name}: {len(findings)} finding(s)")
            all_findings.extend(findings)
        else:
            print(f"  [✓] {name}: no anomalies")

    # Save output
    output = {
        "tool": "ARMS Correlate Module",
        "run_timestamp": datetime.datetime.now(
            datetime.timezone.utc).isoformat(),
        "total_events": len(timeline),
        "total_findings": len(all_findings),
        "findings": all_findings,
        "timeline": timeline
    }

    os.makedirs("outputs", exist_ok=True)
    with open(OUTPUT_FILE, "w") as f:
        json.dump(output, f, indent=2)

    print("\n" + "=" * 60)
    print(f"  SUMMARY: {len(timeline)} events | {len(all_findings)} findings")
    print(f"  Output saved to {OUTPUT_FILE}")
    print("=" * 60 + "\n")


if __name__ == "__main__":
    run()