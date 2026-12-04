# Windows endpoint exercise — 4 December 2026

An isolated Windows 11 Enterprise Evaluation VM ran Python 3.12.10 and Sysmon
15.22 with the repository's `sysmon-config.xml`. It reached the hardened ARMS
web app through a host-only network. The control checks recorded 10 passes,
one HTTPS failure and three warnings. The three five-step scenario scripts
completed one, zero and one steps. The completed steps used only the public
homepage and `/status`; protected routes were denied.

An elevated export produced 930 Sysmon and 1,315 Windows Security records.
`tool/ingest/log_parser.py` normalised all 2,245 records in a separate
endpoint-only pass. These records include VM startup and setup activity.
They were not added to the paired baseline and hardened web totals or used to
score their fifteen actions.

[`summary.json`](summary.json) gives the aggregate measurements and SHA-256
hashes of the original EVTX exports. The raw endpoint records and parsed event
JSON contain VM machine and account details, so they are retained outside the
public repository. The repository's sample files in `logs/endpoint/` remain
available for trying the parser. To repeat the live VM exercise, create a new
isolated Windows VM and follow Appendix A of the report.
