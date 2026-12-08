# ARMS Platform

ARMS is the artefact for COM7014 Advanced Computing Project. It combines a
Docker web application with Python control checks, scenario scripts, log
ingestion, correlation and evidence reports. A Windows VM can supply Sysmon and
Security EVTX logs.

The [measured laboratory evidence](evidence/measured-run-2026-12-04/README.md)
includes separate baseline, hardened and benign web logs, the JSON outputs,
step-to-log mappings, input hashes and five processing-time trials.

The default Compose file runs the hardened web configuration. Use
`docker-compose.baseline.yml` with it to run the baseline configuration. The
two profiles let you repeat the comparison from a clean clone.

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

## Run the baseline and hardened passes

Start each pass with a clean database and clean web logs. Archive any log files
and outputs you want to keep before clearing them. Stop the previous containers
before clearing bind-mounted logs. `docker compose down -v` removes the lab
database volume and resets its test users and documents.

To run the **baseline pass**, select the baseline profile:

```powershell
$env:ARMS_LAB_MODE = 'baseline'
docker compose -f docker-compose.yml -f docker-compose.baseline.yml down -v
docker compose -f docker-compose.yml -f docker-compose.baseline.yml up -d --build
```

To run the **hardened pass**, stop the baseline stack and remove its database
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

The EVTX files in `logs/endpoint/` provide sample Windows records for checking
the parser. The Windows VM exercise in
`evidence/measured-run-2026-12-04/endpoint/` records aggregate outcomes and
SHA-256 hashes for a new Sysmon and Security export. The raw endpoint events
remain outside this public repository because they contain VM account and
machine details. For a new endpoint pass, copy `Sysmon64.exe`,
`sysmon-config.xml` and `scripts/export-evtx.ps1` into `C:\ARMS` in the
isolated VM. Install Sysmon from that folder:

```powershell
.\Sysmon64.exe -accepteula -i .\sysmon-config.xml
```

Run `C:\ARMS\export-evtx.ps1` in elevated PowerShell to export
`sysmon_events.evtx` and `security_events.evtx`. These are the two files read
by `tool/ingest/log_parser.py`. Copy both files into
`logs/endpoint/current/` on the host before ingestion.

This configuration enables process, network and file creation events. To test
cross-source event links, collect EVTX in the same window as the web scenario
and record both sets of timestamps.

For the documented VM exercise, the hardened app was reachable from the VM at
`http://192.168.56.1:9090`. The export command inside the VM was:

```powershell
C:\ARMS\export-evtx.ps1 -ExportPath C:\ARMS\logs
```

The two files were copied from `C:\ARMS\logs` to the host through VirtualBox
guest control. The export includes VM setup activity, so its 2,245 endpoint
records test collection and parsing. They are not part of the paired web
scenario totals. The public evidence directory gives aggregate counts and
SHA-256 digests; it does not contain the raw VM events.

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
When neither endpoint EVTX file is present, ingestion processes the web logs
only. If you supply endpoint evidence, provide both EVTX files together.

## Benign-control run

`tool/scenarios/benign_control.py` sends ordinary requests to `/` and `/status`
for five minutes by default. It supplies a repeatable control for current runs.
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
