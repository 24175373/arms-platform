"""Generate a repeatable five-minute benign web-traffic control run."""

import argparse
import datetime
import json
import time
from pathlib import Path

import requests


def utc_now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def run(base_url, duration_seconds, interval_seconds, output_file):
    if duration_seconds <= 0 or interval_seconds <= 0:
        raise ValueError("Duration and interval must both be positive")

    output_file.parent.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()
    records = []
    paths = ("/", "/status")
    index = 0

    while time.monotonic() - started < duration_seconds:
        path = paths[index % len(paths)]
        timestamp = utc_now()
        try:
            response = requests.get(base_url.rstrip("/") + path, timeout=5)
            records.append({"timestamp": timestamp, "path": path,
                            "status_code": response.status_code})
        except requests.RequestException as exc:
            records.append({"timestamp": timestamp, "path": path,
                            "error": str(exc)})
        index += 1
        remaining = duration_seconds - (time.monotonic() - started)
        if remaining > 0:
            time.sleep(min(interval_seconds, remaining))

    result = {
        "run_type": "benign_control",
        "started_utc": records[0]["timestamp"] if records else utc_now(),
        "finished_utc": utc_now(),
        "duration_seconds": duration_seconds,
        "interval_seconds": interval_seconds,
        "request_count": len(records),
        "requests": records,
    }
    output_file.write_text(json.dumps(result, indent=2), encoding="utf-8")
    failures = sum("error" in record for record in records)
    if failures:
        raise RuntimeError(
            f"{failures} of {len(records)} benign requests failed; inspect {output_file}"
        )
    print(f"Recorded {len(records)} benign requests in {output_file}")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://localhost:9090")
    parser.add_argument("--duration", type=float, default=300)
    parser.add_argument("--interval", type=float, default=10)
    parser.add_argument("--output", type=Path, default=Path("outputs/benign/benign_control.json"))
    args = parser.parse_args()
    run(args.base_url, args.duration, args.interval, args.output)
