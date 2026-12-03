"""
ARMS - Phase 5: Event Correlation and Timeline Builder
Builds a unified investigation timeline from normalised events.
"""

import json
import os
import datetime
import re
from collections import defaultdict
from pathlib import Path

LAB_MODE = os.environ.get("ARMS_LAB_MODE", "hardened").lower()
OUTPUT_DIR = Path(os.environ.get("ARMS_OUTPUT_DIR", f"outputs/{LAB_MODE}"))
INPUT_FILE = OUTPUT_DIR / "normalised_events.json"
OUTPUT_FILE = OUTPUT_DIR / "timeline.json"

SUSPICIOUS_PATHS = ["/admin", "/admin/export"]
SUSPICIOUS_PATTERNS = [
    ("rapid_requests", lambda events: detect_rapid_requests(events)),
    ("admin_access", lambda events: detect_admin_access(events)),
    ("auth_failures", lambda events: detect_auth_failures(events)),
    ("bulk_download", lambda events: detect_bulk_download(events)),
]


def event_time(event):
    """Return a UTC event time, or None when the source has no usable time."""
    raw = event.get("timestamp_utc")
    if not raw:
        return None
    try:
        value = datetime.datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
        return value if value.tzinfo else value.replace(tzinfo=datetime.timezone.utc)
    except ValueError:
        return None


def detect_rapid_requests(events, threshold=5, window_seconds=5):
    """Flag five requests to the same URI from one IP within five seconds."""
    grouped = defaultdict(list)
    for event in events:
        if event.get("source") != "nginx_access":
            continue
        stamp = event_time(event)
        if stamp is not None:
            grouped[(event.get("src_ip"), event.get("path", "").split("?", 1)[0])].append(stamp)

    findings = []
    for (source_ip, path), stamps in grouped.items():
        stamps.sort()
        for index in range(len(stamps) - threshold + 1):
            first, last = stamps[index], stamps[index + threshold - 1]
            span = (last - first).total_seconds()
            if 0 <= span <= window_seconds:
                findings.append({
                    "type": "rapid_requests",
                    "detail": f"{threshold} requests to {path} from {source_ip} within {span:.3f} seconds",
                    "severity": "MEDIUM",
                    "timestamp": last.isoformat(),
                    "src_ip": source_ip,
                    "path": path,
                    "count": threshold,
                    "window_seconds": span,
                })
                break
    return findings


def detect_admin_access(events):
    findings = []
    admin_hits = [e for e in events
                  if e.get("source") == "nginx_access"
                  and e.get("path", "").startswith("/admin")]
    for e in admin_hits:
        findings.append({
            "type": "admin_access",
            "detail": f"Admin path accessed: {e.get('path')} - status {e.get('status_code')} from {e.get('src_ip')}",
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


def detect_bulk_download(events, threshold=3, window_seconds=10):
    """Flag three distinct successful document downloads from one IP in ten seconds."""
    grouped = defaultdict(list)
    for event in events:
        if event.get("source") != "nginx_access" or event.get("status_code") != 200:
            continue
        path = event.get("path", "").split("?", 1)[0]
        match = re.fullmatch(r"/documents/download/(\d+)", path)
        stamp = event_time(event)
        if match and stamp is not None:
            grouped[event.get("src_ip")].append((stamp, match.group(1)))

    findings = []
    for source_ip, downloads in grouped.items():
        downloads.sort(key=lambda item: item[0])
        for index, (first, _) in enumerate(downloads):
            window = [(stamp, document_id) for stamp, document_id in downloads[index:]
                      if 0 <= (stamp - first).total_seconds() <= window_seconds]
            distinct_ids = {document_id for _, document_id in window}
            if len(distinct_ids) >= threshold:
                findings.append({
                    "type": "bulk_download",
                    "detail": f"{len(distinct_ids)} distinct documents downloaded by {source_ip} within ten seconds",
                    "severity": "HIGH",
                    "timestamp": window[-1][0].isoformat(),
                    "src_ip": source_ip,
                    "document_count": len(distinct_ids),
                })
                break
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
            print(f"  [OK] {name}: no anomalies")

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

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    with open(OUTPUT_FILE, "w") as f:
        json.dump(output, f, indent=2)

    print("\n" + "=" * 60)
    print(f"  SUMMARY: {len(timeline)} events | {len(all_findings)} findings")
    print(f"  Output saved to {OUTPUT_FILE}")
    print("=" * 60 + "\n")


if __name__ == "__main__":
    run()
