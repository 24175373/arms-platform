"""
ARMS - Phase 4: Log Ingestion and Normalisation
Parses nginx, Flask, and Windows endpoint logs (EVTX).
"""
import re
import json
import os
import datetime
import hashlib
from pathlib import Path
from Evtx.Evtx import Evtx
import xml.etree.ElementTree as ET

WEB_LOG_DIR = Path(os.environ.get("ARMS_WEB_LOG_DIR", "logs/web"))
ENDPOINT_LOG_DIR = Path(os.environ.get("ARMS_ENDPOINT_LOG_DIR", "logs/endpoint/current"))
NGINX_LOG = WEB_LOG_DIR / "access.log"
APP_LOG = WEB_LOG_DIR / "app.log"
SYSMON_EVTX = ENDPOINT_LOG_DIR / "sysmon_events.evtx"
SECURITY_EVTX = ENDPOINT_LOG_DIR / "security_events.evtx"
LAB_MODE = os.environ.get("ARMS_LAB_MODE", "hardened").lower()
OUTPUT_DIR = Path(os.environ.get("ARMS_OUTPUT_DIR", f"outputs/{LAB_MODE}"))
OUTPUT_FILE = OUTPUT_DIR / "normalised_events.json"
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
        print(f"   Parsed {count} nginx access events")
    except FileNotFoundError:
        print(f"   [!] Log file not found: {NGINX_LOG}")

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
        print(f"   Parsed {count} Flask app events")
    except FileNotFoundError:
        print(f"   [!] Log file not found: {APP_LOG}")

def normalise_app_time(raw):
    try:
        dt = datetime.datetime.strptime(raw.strip(), "%Y-%m-%d %H:%M:%S,%f")
        return dt.replace(tzinfo=datetime.timezone.utc).isoformat()
    except Exception:
        return raw

def parse_evtx(filepath, source_label):
    print(f"\n[*] Parsing {source_label} ({filepath})...")
    count = 0
    try:
        with Evtx(filepath) as log:
            for record in log.records():
                try:
                    xml_str = record.xml()
                    root = ET.fromstring(xml_str)
                    ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
                    sys_el = root.find("e:System", ns)
                    time_created = sys_el.find("e:TimeCreated", ns)
                    ts = time_created.attrib.get("SystemTime", "") if time_created is not None else ""
                    event_id_el = sys_el.find("e:EventID", ns)
                    event_id = event_id_el.text if event_id_el is not None else ""
                    computer_el = sys_el.find("e:Computer", ns)
                    computer = computer_el.text if computer_el is not None else ""
                    data_el = root.find("e:EventData", ns)
                    event_data = {}
                    if data_el is not None:
                        for d in data_el.findall("e:Data", ns):
                            name = d.attrib.get("Name", "")
                            value = d.text or ""
                            if name:
                                event_data[name] = value
                    event = {
                        "source": source_label,
                        "timestamp_utc": ts,
                        "event_id": event_id,
                        "computer": computer,
                        "event_data": event_data,
                        "raw": xml_str[:300]
                    }
                    EVENTS.append(event)
                    count += 1
                except Exception:
                    continue
        print(f"   Parsed {count} {source_label} events")
    except FileNotFoundError:
        print(f"   [!] File not found: {filepath}")

def save_events():
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    output = {
        "tool": "ARMS Ingest Module",
        "run_timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "total_events": len(EVENTS),
        "sources": {
            "nginx_access": sum(1 for e in EVENTS if e["source"] == "nginx_access"),
            "flask_app": sum(1 for e in EVENTS if e["source"] == "flask_app"),
            "sysmon": sum(1 for e in EVENTS if e["source"] == "sysmon"),
            "security_log": sum(1 for e in EVENTS if e["source"] == "security_log")
        },
        "log_hashes": {
            "nginx_access_log": sha256_file(NGINX_LOG),
            "app_log": sha256_file(APP_LOG),
            "sysmon_evtx": sha256_file(SYSMON_EVTX),
            "security_evtx": sha256_file(SECURITY_EVTX)
        },
        "events": EVENTS
    }
    with open(OUTPUT_FILE, "w") as f:
        json.dump(output, f, indent=2)
    print(f"\n   Events saved to {OUTPUT_FILE}")
    return output

def run():
    EVENTS.clear()
    print("=" * 60)
    print("  ARMS - Log Ingestion and Normalisation")
    print(f"  Time: {datetime.datetime.now(datetime.timezone.utc).isoformat()}")
    print("=" * 60)
    parse_nginx_access_log()
    parse_app_log()
    endpoint_files = (SYSMON_EVTX.is_file(), SECURITY_EVTX.is_file())
    if all(endpoint_files):
        parse_evtx(SYSMON_EVTX, "sysmon")
        parse_evtx(SECURITY_EVTX, "security_log")
    elif any(endpoint_files):
        raise FileNotFoundError(
            "Endpoint ingestion requires both sysmon_events.evtx and security_events.evtx"
        )
    else:
        print("\n[*] No endpoint EVTX supplied for this pass; processing web logs only")
    output = save_events()
    print("\n" + "=" * 60)
    print(f"  SUMMARY: {output['total_events']} total events ingested")
    for k, v in output['sources'].items():
        print(f"    {k}: {v}")
    print("=" * 60 + "\n")

if __name__ == "__main__":
    run()
