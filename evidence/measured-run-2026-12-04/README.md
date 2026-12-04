# Measured laboratory run — 4 December 2026

This directory contains the web logs and machine-readable outputs for the
baseline, hardened and benign-control passes discussed in the report. Each pass
has its own `logs/` and `outputs/` directory. The three scenario scripts each
record five actions. `step_ledger.json` links those actions to Nginx access-log
lines in the two scenario passes.

| Pass | Nginx records | Flask records | Normalised web events | Rule findings |
| --- | ---: | ---: | ---: | ---: |
| Baseline scenarios | 26 | 31 | 57 | 10 |
| Hardened scenarios | 27 | 33 | 60 | 9 |
| Five-minute benign control | 30 | 30 | 60 | 0 |

The baseline scripts completed 15 of 15 steps. The hardened scripts completed
two of 15 steps: a public homepage request and a burst of requests to the public
`/status` route. The protected admin, login, document and export actions were
denied. A completed script step, a web request record and a correlation finding
are different measurements. The findings are grouped rule outputs, not a count
of successful attacks.

The benign control sent 30 requests, alternating between `/` and `/status` at
ten-second intervals. Its request list is in
`benign/outputs/benign_control.json`. Its separate web logs contain 30 Nginx
and 30 Flask records. None of the four rules produced a finding for that
workload.

Each scenario pass includes `report_evidence_pack.json`. Its integrity
manifest contains SHA-256 digests for six inputs: checks, three scenario
evidence files, normalised events and the timeline. The matching files are in
the same pass's `outputs/` directory. Recalculate a digest on any of those
files to check it against the manifest. The archive's `.gitattributes` keeps
these measured files byte-for-byte so the digests also match after a clone.

`timing/pipeline_times.json` records five complete hardened processing trials.
Each trial began with the archived hardened web logs and ended when ingest,
correlate and report had written their outputs. The measured median was 2.008
seconds. Analyst review was outside this timed task.

The paired web passes did not ingest Windows endpoint records. The
`endpoint/` directory records aggregate outcomes from a Windows VM exercise
against the hardened app. The raw Sysmon and Security EVTX files contain VM
account and machine details and are retained outside this public repository.
Their 2,245 records include VM setup activity, so they are not
added to the web totals above or used to score the paired web steps.
