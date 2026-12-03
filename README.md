# ARMS Platform

ARMS is the artefact for COM7014 Advanced Computing Project. It combines a
Docker web application with Python control checks, scenario scripts, log
ingestion, correlation and evidence reports. A Windows VM can supply Sysmon and
Security EVTX logs.

The **default web configuration is hardened**. The separate baseline Compose
override is a new reconstruction for repeatable laboratory runs. The original
baseline configuration was not retained in Git, so new results must be labelled
as new results rather than presented as the earlier evaluation.

## Requirements

- Docker Desktop with the Linux engine running
- Python 3.11 or later
- For endpoint testing: an isolated Windows VM, Sysmon and an elevated PowerShell session

From the repository root, install the Python tool dependencies:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

The Docker web application installs its own dependencies when built.

## Start the hardened web tier

```powershell
docker compose up -d --build
docker compose ps
curl.exe http://localhost:9090/
```

The published port is **9090**. Nginx proxies to Flask on internal port 5000;
MySQL stays on the internal backend network. The web tier creates
`logs/web/access.log`, `logs/web/error.log` and `logs/web/app.log` as it runs.

## Run a new baseline or hardened pass

Start each pass with a clean database and clean web logs. Archive any log files
and outputs you want to keep before clearing them. Stop the previous containers
before clearing bind-mounted logs. `docker compose down -v` removes the lab
database volume and resets its test users and documents.

For a **new baseline pass**, use the reconstructed baseline configuration:

```powershell
$env:ARMS_LAB_MODE = 'baseline'
docker compose -f docker-compose.yml -f docker-compose.baseline.yml down -v
docker compose -f docker-compose.yml -f docker-compose.baseline.yml up -d --build
```

For a **new hardened pass**, stop the baseline stack and remove its database
volume first, then use the default configuration:

```powershell
docker compose -f docker-compose.yml -f docker-compose.baseline.yml down -v
$env:ARMS_LAB_MODE = 'hardened'
docker compose up -d --build
```

Run these host-side commands once per pass from the repository root:

```powershell
python tool/checks/run_checks.py
python tool/scenarios/scenario1_web_misconfig.py
python tool/scenarios/scenario2_credential_misuse.py
python tool/scenarios/scenario3_data_staging.py
```

The files for each pass go into `outputs/baseline/` or `outputs/hardened/`.
Save the web logs for one pass before starting the next; otherwise the next
ingestion will mix both passes. The scripts accept `ARMS_OUTPUT_DIR` if you need
another output directory. If you publish the web tier on a different local
port, set `ARMS_TARGET_PORT` for `run_checks.py` and `ARMS_BASE_URL` for the
scenario scripts.

## Endpoint logs and evidence processing

The committed EVTX files in `logs/endpoint/` are earlier sample data. They are
not automatically used in a new pass. For new endpoint evidence, install Sysmon
inside the isolated Windows VM using `sysmon-config.xml`, then run the new
`scripts/export-evtx.ps1` there in elevated PowerShell. Copy the resulting
`sysmon_events.evtx` and `security_events.evtx` into
`logs/endpoint/current/` on the host. The older `scripts/export-logs.ps1`
produces JSON for separate inspection; the ingest module reads EVTX, not that
JSON format.

After copying the Sysmon executable and this configuration into the VM, the
installation command is:

```powershell
.\Sysmon64.exe -accepteula -i .\sysmon-config.xml
```

The added configuration enables process, network and file creation events for
new runs. It is not a copy of the configuration used in the earlier evaluation.

Then run:

```powershell
python tool/ingest/log_parser.py
python tool/correlate/timeline.py
python tool/report/generate_report.py
```

The ingest module reads web logs from `logs/web/` and fresh endpoint logs from
`logs/endpoint/current/`. You can set `ARMS_WEB_LOG_DIR` and
`ARMS_ENDPOINT_LOG_DIR` to use archived log folders. The report generator
records file hashes and the current pass's scenario results. It deliberately
leaves `detection_coverage_pct` unset until each ground-truth step has been
matched to observed evidence; a count of findings is not a coverage percentage.

## New benign-control run

`tool/scenarios/benign_control.py` sends ordinary requests to `/` and `/status`
for five minutes by default. This script was added after the earlier evaluation.
Run it against a clean web-log window, then ingest and correlate those logs in
a separate `ARMS_LAB_MODE=benign` output directory. Do not combine the benign
window with attack traffic when checking false positives.

```powershell
python tool/scenarios/benign_control.py
```

## Tests

```powershell
python -m unittest discover -s tests -v
```
