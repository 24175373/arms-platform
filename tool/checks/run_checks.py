"""
ARMS - Phase 2: Security Control Checks
Checks: TLS, open ports, HTTP security headers, admin exposure, server info disclosure
"""

import socket
import ssl
import requests
import json
import datetime
import os
from pathlib import Path

TARGET_HOST = os.environ.get("ARMS_TARGET_HOST", "localhost")
TARGET_PORT = int(os.environ.get("ARMS_TARGET_PORT", "9090"))
BASE_URL = f"http://{TARGET_HOST}:{TARGET_PORT}"
LAB_MODE = os.environ.get("ARMS_LAB_MODE", "hardened").lower()
OUTPUT_DIR = Path(os.environ.get("ARMS_OUTPUT_DIR", f"outputs/{LAB_MODE}"))

RESULTS = []

def utc_now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")

def record(check_id, name, status, detail, recommendation=""):
    result = {
        "check_id": check_id,
        "name": name,
        "status": status,  # PASS / FAIL / WARN
        "detail": detail,
        "recommendation": recommendation,
        "timestamp": utc_now()
    }
    RESULTS.append(result)
    icon = "OK" if status == "PASS" else ("X" if status == "FAIL" else "!")
    print(f"  [{icon}] {name}: {status} - {detail}")

def check_tls():
    print("\n[1] TLS / HTTPS Check")
    try:
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(socket.socket(), server_hostname=TARGET_HOST) as s:
            s.connect((TARGET_HOST, 443))
        record("C01", "TLS/HTTPS Available", "PASS", "HTTPS on port 443 is available")
    except Exception as e:
        record("C01", "TLS/HTTPS Available", "FAIL",
               f"No HTTPS detected on port 443: {e}",
               "Deploy a TLS certificate and enforce HTTPS. Redirect all HTTP to HTTPS.")

def check_open_ports():
    print("\n[2] Open Ports Check")
    ports = {
        80: "HTTP (should redirect to HTTPS)",
        443: "HTTPS",
        3306: "MySQL (should NOT be exposed)",
        5000: "Flask direct (should NOT be exposed)",
        TARGET_PORT: "Reverse proxy entry point (expected open)"
    }
    for port, desc in ports.items():
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(1)
        result = s.connect_ex((TARGET_HOST, port))
        s.close()
        if port == TARGET_PORT:
            status = "PASS" if result == 0 else "FAIL"
            detail = f"Port {port} ({desc}) is {'open' if result == 0 else 'closed'}"
            record("C02a", f"Port {port} open", status, detail)
        elif port in (3306, 5000):
            status = "PASS" if result != 0 else "FAIL"
            detail = f"Port {port} ({desc}) is {'closed - good' if result != 0 else 'OPEN - exposed to host'}"
            rec = f"Restrict port {port} to internal Docker network only. Do not bind to host." if result == 0 else ""
            record(f"C02b-{port}", f"Port {port} not exposed", status, detail, rec)
        else:
            status = "WARN"
            detail = f"Port {port} ({desc}) is {'open' if result == 0 else 'closed'}"
            record(f"C02c-{port}", f"Port {port} status", status, detail)

def check_security_headers():
    print("\n[3] HTTP Security Headers Check")
    try:
        resp = requests.get(BASE_URL, timeout=5)
        headers = resp.headers
        checks = [
            ("C03a", "X-Frame-Options",         "X-Frame-Options",           "Add: X-Frame-Options: DENY"),
            ("C03b", "X-Content-Type-Options",   "X-Content-Type-Options",    "Add: X-Content-Type-Options: nosniff"),
            ("C03c", "X-XSS-Protection",         "X-XSS-Protection",          "Add: X-XSS-Protection: 1; mode=block"),
            ("C03d", "Strict-Transport-Security","Strict-Transport-Security",  "Add HSTS header once HTTPS is enabled"),
            ("C03e", "Content-Security-Policy",  "Content-Security-Policy",   "Add a restrictive CSP header"),
            ("C03f", "Referrer-Policy",          "Referrer-Policy",            "Add: Referrer-Policy: strict-origin-when-cross-origin"),
        ]
        for check_id, name, header, rec in checks:
            if header in headers:
                record(check_id, f"Header: {name}", "PASS", f"Present: {headers[header]}")
            else:
                record(check_id, f"Header: {name}", "FAIL", f"Header absent", rec)
    except Exception as e:
        record("C03", "Security Headers", "FAIL", f"Could not reach target: {e}")

def check_server_disclosure():
    print("\n[4] Server Version Disclosure Check")
    try:
        resp = requests.get(BASE_URL, timeout=5)
        server = resp.headers.get("Server", "")
        if server and any(v in server for v in ["nginx/", "Apache/", "IIS/"]):
            record("C04", "Server Version Disclosure", "FAIL",
                   f"Server header reveals version: {server}",
                   "Set 'server_tokens off' in nginx.conf to suppress version disclosure.")
        elif server:
            record("C04", "Server Version Disclosure", "WARN",
                   f"Server header present but no version: {server}")
        else:
            record("C04", "Server Version Disclosure", "PASS", "No Server header present")
    except Exception as e:
        record("C04", "Server Version Disclosure", "FAIL", f"Could not reach target: {e}")

def check_admin_exposure():
    print("\n[5] Unauthenticated Admin Exposure Check")
    try:
        resp = requests.get(f"{BASE_URL}/admin", timeout=5, allow_redirects=False)
        if resp.status_code == 200:
            record("C05", "Admin Panel Authentication", "FAIL",
                   f"/admin returned HTTP 200 with no authentication (body length: {len(resp.content)} bytes)",
                   "Require authentication for /admin. Return 401/403 or redirect to login.")
        elif resp.status_code in (401, 403):
            record("C05", "Admin Panel Authentication", "PASS",
                   f"/admin rejected unauthenticated access (HTTP {resp.status_code})")
        elif resp.status_code in (301, 302):
            record("C05", "Admin Panel Authentication", "PASS",
                   f"/admin redirected unauthenticated access (HTTP {resp.status_code})")
        else:
            record("C05", "Admin Panel Authentication", "WARN",
                   f"/admin returned HTTP {resp.status_code}")
    except Exception as e:
        record("C05", "Admin Panel Authentication", "FAIL", f"Could not reach /admin: {e}")

def save_results():
    output = {
        "tool": "ARMS Checks Module",
        "configuration": LAB_MODE,
        "target": BASE_URL,
        "run_timestamp": utc_now(),
        "total_checks": len(RESULTS),
        "passed": sum(1 for r in RESULTS if r["status"] == "PASS"),
        "failed": sum(1 for r in RESULTS if r["status"] == "FAIL"),
        "warnings": sum(1 for r in RESULTS if r["status"] == "WARN"),
        "results": RESULTS
    }
    outfile = OUTPUT_DIR / "checks.json"
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    with open(outfile, "w") as f:
        json.dump(output, f, indent=2)
    print(f"\n  Results saved to {outfile}")
    return output

def run():
    RESULTS.clear()
    print("=" * 60)
    print("  ARMS - Security Control Checks")
    print(f"  Target: {BASE_URL}")
    print(f"  Time:   {utc_now()}")
    print("=" * 60)
    check_tls()
    check_open_ports()
    check_security_headers()
    check_server_disclosure()
    check_admin_exposure()
    output = save_results()
    print("\n" + "=" * 60)
    print(f"  SUMMARY: {output['passed']} passed | {output['failed']} failed | {output['warnings']} warnings")
    print("=" * 60 + "\n")

if __name__ == "__main__":
    run()
