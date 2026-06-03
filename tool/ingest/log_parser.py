"""
ARMS - Phase 4: Log Ingestion and Normalisation
Parses nginx access logs and Flask app logs into normalised JSON events.
"""

import re
import json
import os
import datetime
import hashlib

NGINX_LOG = "logs\\web\\access.log"
APP_LOG = "logs\\web\\app.log"
OUTPUT_FILE = "outputs\\normalised_events.json"

EVENTS = []


def sha256_file(filepath):
    h = hashlib.sha256()
    try:
        with open(filepath, "rb") as f:
            h.update(f.read())
        return h.hexdigest()
    except Exception:
        return "unavailable"


def parse_nginx_access_log():
    print("\n[1] Parsing nginx access log...")
    pattern = re.compile(
        r'(?P<ip>\S+) - (?P<user>\S+) \[(?P<time>[^\]]+)\] '
        r'"(?P<method>\S+) (?P<path>\S+) (?P<proto>[^"]+)" '
        r'(?P<status>\d+) (?P<size>\d+) '
        r'"(?P<referer>[^"]*)" "(?P<agent>[^"]*)"'
    )
    count = 0
    try:
        with open(NGINX_LOG, "r") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                m = pattern.match(line)
                if m:
                    event = {
                        "source": "nginx_access",
                        "timestamp_raw": m.group("time"),
                        "timestamp_utc": normalise_nginx_time(m.group("time")),
                        "src_ip": m.group("ip"),
                        "method": m.group("method"),
                        "path": m.group("path"),
                        "status_code": int(m.group("status")),
                        "response_size": int(m.group("size")),
                        "user_agent": m.group("agent"),
                        "raw": line
                    }
                    EVENTS.append(event)
                    count += 1
                else:
                    print(f"  [!] Unmatched line: {line[:80]}")
        print(f"  Parsed {count} nginx access events")
    except FileNotFoundError:
        print(f"  [!] Log file not found: {NGINX_LOG}")


def normalise_nginx_time(raw):
    try:
        dt = datetime.datetime.strptime(raw, "%d/%b/%Y:%H:%M:%S %z")
        return dt.astimezone(datetime.timezone.utc).isoformat()
    except Exception:
        return raw


def parse_app_log():
    print("\n[2] Parsing Flask app log...")
    count = 0
    try:
        with open(APP_LOG, "r") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                parts = line.split("|")
                if len(parts) >= 3:
                    event = {
                        "source": "flask_app",
                        "timestamp_raw": parts[0],
                        "timestamp_utc": normalise_app_time(parts[0]),
                        "level": parts[1] if len(parts) > 1 else "UNKNOWN",
                        "message": parts[2] if len(parts) > 2 else "",
                        "src_ip": parts[3].strip() if len(parts) > 3 else "",
                        "raw": line
                    }
                    EVENTS.append(event)
                    count += 1
        print(f"  Parsed {count} Flask app events")
    except FileNotFoundError:
        print(f"  [!] Log file not found: {APP_LOG}")


def normalise_app_time(raw):
    try:
        dt = datetime.datetime.strptime(raw.strip(), "%Y-%m-%d %H:%M:%S,%f")
        return dt.replace(tzinfo=datetime.timezone.utc).isoformat()
    except Exception:
        return raw


def save_events():
    os.makedirs("outputs", exist_ok=True)
    output = {
        "tool": "ARMS Ingest Module",
        "run_timestamp": datetime.datetime.now(
            datetime.timezone.utc).isoformat(),
        "total_events": len(EVENTS),
        "sources": {
            "nginx_access": sum(1 for e in EVENTS if e["source"] == "nginx_access"),
            "flask_app": sum(1 for e in EVENTS if e["source"] == "flask_app")
        },
        "log_hashes": {
            "nginx_access_log": sha256_file(NGINX_LOG),
            "app_log": sha256_file(APP_LOG)
        },
        "events": EVENTS
    }
    with open(OUTPUT_FILE, "w") as f:
        json.dump(output, f, indent=2)
    print(f"\n  Events saved to {OUTPUT_FILE}")
    return output


def run():
    print("=" * 60)
    print("  ARMS - Log Ingestion and Normalisation")
    print(f"  Time: {datetime.datetime.now(datetime.timezone.utc).isoformat()}")
    print("=" * 60)
    parse_nginx_access_log()
    parse_app_log()
    output = save_events()
    print("\n" + "=" * 60)
    print(f"  SUMMARY: {output['total_events']} total events ingested")
    print(f"  nginx: {output['sources']['nginx_access']} | flask: {output['sources']['flask_app']}")
    print(f"  nginx log SHA-256: {output['log_hashes']['nginx_access_log'][:32]}...")
    print(f"  app log SHA-256:   {output['log_hashes']['app_log'][:32]}...")
    print("=" * 60 + "\n")


if __name__ == "__main__":
    run()