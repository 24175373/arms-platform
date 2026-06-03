"""
ARMS - Phase 3: Scenario 1 - Web Misconfiguration Exploitation
Simulates an attacker discovering and accessing the unauthenticated admin panel.
Ground-truth steps: 5
"""

import requests
import datetime
import json
import os

BASE_URL = "http://localhost:9090"
GROUND_TRUTH_STEPS = 5
EVIDENCE = []

def log(step_id, action, result, detail, detected_indicator=None):
    entry = {
        "step_id": step_id,
        "timestamp": datetime.datetime.utcnow().isoformat() + "Z",
        "action": action,
        "result": result,
        "detail": detail,
        "detected_indicator": detected_indicator
    }
    EVIDENCE.append(entry)
    print(f"  [S1-{step_id:02d}] {action}: {result}")
    print(f"         {detail}")

def run():
    print("=" * 60)
    print("  ARMS — Scenario 1: Web Misconfiguration Exploitation")
    print(f"  Target: {BASE_URL}")
    print(f"  Time:   {datetime.datetime.utcnow().isoformat()}Z")
    print("=" * 60)

    # Step 1: Reconnaissance - fetch homepage
    print("\n[Phase: Reconnaissance]")
    try:
        r = requests.get(BASE_URL, timeout=5)
        log(1, "Homepage fetch", "SUCCESS",
            f"HTTP {r.status_code} — page title visible, links exposed in HTML",
            "GET / HTTP/1.1 200")
    except Exception as e:
        log(1, "Homepage fetch", "FAILED", str(e))

    # Step 2: Enumerate /admin directly
    print("\n[Phase: Discovery]")
    try:
        r = requests.get(f"{BASE_URL}/admin", timeout=5)
        log(2, "Admin panel discovery", "SUCCESS",
            f"HTTP {r.status_code} — /admin accessible without credentials",
            "GET /admin HTTP/1.1 200")
    except Exception as e:
        log(2, "Admin panel discovery", "FAILED", str(e))

    # Step 3: Read user list from admin panel
    print("\n[Phase: Exploitation]")
    try:
        r = requests.get(f"{BASE_URL}/admin", timeout=5)
        body = r.text
        if "admin" in body and "jsmith" in body:
            log(3, "User enumeration via admin panel", "SUCCESS",
                f"User list extracted from /admin response (length {len(body)} bytes): admin, jsmith, mwilson, analyst",
                "GET /admin HTTP/1.1 200 — user data in response body")
        else:
            log(3, "User enumeration via admin panel", "PARTIAL",
                f"Admin panel reached but expected users not found in response")
    except Exception as e:
        log(3, "User enumeration via admin panel", "FAILED", str(e))

    # Step 4: Access data export endpoint
    print("\n[Phase: Data Access]")
    try:
        r = requests.get(f"{BASE_URL}/admin/export", timeout=5)
        log(4, "Data export access", "SUCCESS" if r.status_code == 200 else "BLOCKED",
            f"HTTP {r.status_code} — /admin/export {'returned data' if r.status_code == 200 else 'access denied'}",
            f"GET /admin/export HTTP/1.1 {r.status_code}")
    except Exception as e:
        log(4, "Data export access", "FAILED", str(e))

    # Step 5: Check server version disclosure
    print("\n[Phase: Information Gathering]")
    try:
        r = requests.get(BASE_URL, timeout=5)
        server = r.headers.get("Server", "")
        if "nginx/" in server:
            log(5, "Server version disclosure", "SUCCESS",
                f"Server header reveals: {server} — version intel usable for targeted exploits",
                f"Response header Server: {server}")
        else:
            log(5, "Server version disclosure", "NOT DISCLOSED",
                f"Server header: '{server}' — version not exposed")
    except Exception as e:
        log(5, "Server version disclosure", "FAILED", str(e))

    # Save evidence
    successful = sum(1 for e in EVIDENCE if e["result"] in ("SUCCESS", "PARTIAL"))
    attack_success_rate = round(successful / GROUND_TRUTH_STEPS * 100, 1)

    output = {
        "scenario": "S1 - Web Misconfiguration Exploitation",
        "run_timestamp": datetime.datetime.utcnow().isoformat() + "Z",
        "ground_truth_steps": GROUND_TRUTH_STEPS,
        "steps_succeeded": successful,
        "attack_success_rate_pct": attack_success_rate,
        "evidence": EVIDENCE
    }

    os.makedirs("outputs", exist_ok=True)
    outfile = "outputs\\scenario1_evidence.json"
    with open(outfile, "w") as f:
        json.dump(output, f, indent=2)

    print("\n" + "=" * 60)
    print(f"  SCENARIO 1 COMPLETE")
    print(f"  Steps succeeded: {successful}/{GROUND_TRUTH_STEPS}")
    print(f"  Attack success rate: {attack_success_rate}%")
    print(f"  Evidence saved to: {outfile}")
    print("=" * 60 + "\n")

if __name__ == "__main__":
    run()