"""
ARMS - Phase 3: Scenario 3 - Data Staging and Transfer Simulation
Ground-truth steps: 5
"""

import requests
import datetime
import json
import os
from pathlib import Path

BASE_URL = os.environ.get("ARMS_BASE_URL", "http://localhost:9090").rstrip("/")
LAB_MODE = os.environ.get("ARMS_LAB_MODE", "hardened").lower()
OUTPUT_DIR = Path(os.environ.get("ARMS_OUTPUT_DIR", f"outputs/{LAB_MODE}"))
GROUND_TRUTH_STEPS = 5
EVIDENCE = []


def log(step_id, action, result, detail, indicator=None):
    entry = {
        "step_id": step_id,
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "action": action,
        "result": result,
        "detail": detail,
        "detected_indicator": indicator
    }
    EVIDENCE.append(entry)
    print(f"  [S3-{step_id:02d}] {action}: {result}")
    print(f"         {detail}")


def run():
    EVIDENCE.clear()
    print("=" * 60)
    print("  ARMS - Scenario 3: Data Staging and Transfer")
    print(f"  Target: {BASE_URL}")
    print("=" * 60)

    sess = requests.Session()

    # Step 1: Authenticate to gain access
    print("\n[Phase: Initial Access]")
    try:
        r = sess.post(
            f"{BASE_URL}/login",
            data={"username": "admin", "password": "admin123"},
            allow_redirects=False,
            timeout=5
        )
        if r.status_code == 302:
            log(1, "Authentication", "SUCCESS",
                f"HTTP {r.status_code} - logged in as admin",
                f"POST /login {r.status_code} - session established")
        else:
            log(1, "Authentication", "BLOCKED",
                f"HTTP {r.status_code} - login failed",
                f"POST /login {r.status_code}")
    except Exception as e:
        log(1, "Authentication", "FAILED", str(e))

    # Step 2: Enumerate documents (staging reconnaissance)
    print("\n[Phase: Data Reconnaissance]")
    try:
        r = sess.get(
            f"{BASE_URL}/documents",
            allow_redirects=False,
            timeout=5
        )
        if r.status_code == 200:
            doc_count = r.text.count("Download")
            log(2, "Document enumeration", "SUCCESS",
                f"HTTP 200 - found {doc_count} downloadable documents",
                "GET /documents 200 - document inventory obtained")
        elif r.status_code == 302:
            log(2, "Document enumeration", "BLOCKED",
                "HTTP 302 - redirected to login",
                "GET /documents 302")
        else:
            log(2, "Document enumeration", "WARN",
                f"HTTP {r.status_code}")
    except Exception as e:
        log(2, "Document enumeration", "FAILED", str(e))

    # Step 3: Bulk document download (staging simulation)
    print("\n[Phase: Data Staging]")
    staged = []
    for doc_id in range(1, 4):
        try:
            r = sess.get(
                f"{BASE_URL}/documents/download/{doc_id}",
                allow_redirects=False,
                timeout=5
            )
            if r.status_code == 200:
                staged.append(doc_id)
        except Exception:
            pass

    if staged:
        log(3, "Bulk document download", "SUCCESS" if len(staged) == 3 else "PARTIAL",
            f"Downloaded {len(staged)} documents: IDs {staged}",
            f"GET /documents/download/[1-3] 200 - bulk access pattern")
    else:
        log(3, "Bulk document download", "BLOCKED",
            "No documents downloaded - access denied",
            "GET /documents/download/* - blocked")

    # Step 4: Access admin export endpoint (mass data collection)
    print("\n[Phase: Mass Data Collection]")
    try:
        r = sess.get(
            f"{BASE_URL}/admin/export",
            allow_redirects=False,
            timeout=5
        )
        if r.status_code == 200:
            data = r.json()
            user_count = len(data.get("users", []))
            doc_count = len(data.get("documents", []))
            log(4, "Mass data export via admin endpoint", "SUCCESS",
                f"HTTP 200 - exported {user_count} users and {doc_count} documents",
                "GET /admin/export 200 - full dataset extracted")
        elif r.status_code == 403:
            log(4, "Mass data export via admin endpoint", "BLOCKED",
                "HTTP 403 - export denied, role check enforced",
                "GET /admin/export 403 - access control working")
        else:
            log(4, "Mass data export via admin endpoint", "WARN",
                f"HTTP {r.status_code}")
    except Exception as e:
        log(4, "Mass data export via admin endpoint", "FAILED", str(e))

    # Step 5: Simulate exfiltration indicator
    # (repeated rapid requests to mimic data transfer behaviour)
    print("\n[Phase: Exfiltration Indicator]")
    try:
        responses = []
        for i in range(5):
            r = sess.get(
                f"{BASE_URL}/status",
                timeout=5
            )
            responses.append(r.status_code)

        success_count = responses.count(200)
        result = "SUCCESS" if success_count == 5 else ("PARTIAL" if success_count else "BLOCKED")
        log(5, "Rapid repeated requests (exfiltration pattern)", result,
            f"{success_count}/5 requests succeeded - rapid access pattern logged",
            "GET /status x5 rapid - anomalous request frequency indicator")
    except Exception as e:
        log(5, "Rapid repeated requests", "FAILED", str(e))

    # Save results
    succeeded = sum(1 for e in EVIDENCE if e["result"] == "SUCCESS")
    rate = round(succeeded / GROUND_TRUTH_STEPS * 100, 1)

    output = {
        "scenario": "S3 - Data Staging and Transfer",
        "run_timestamp": datetime.datetime.now(
            datetime.timezone.utc).isoformat(),
        "ground_truth_steps": GROUND_TRUTH_STEPS,
        "steps_succeeded": succeeded,
        "attack_success_rate_pct": rate,
        "evidence": EVIDENCE
    }

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    outfile = OUTPUT_DIR / "scenario3_evidence.json"
    with open(outfile, "w") as f:
        json.dump(output, f, indent=2)

    print("\n" + "=" * 60)
    print("  SCENARIO 3 COMPLETE")
    print(f"  Steps succeeded: {succeeded}/{GROUND_TRUTH_STEPS}")
    print(f"  Attack success rate: {rate}%")
    print(f"  Evidence saved to: {outfile}")
    print("=" * 60 + "\n")


if __name__ == "__main__":
    run()
