# Run in an elevated PowerShell session on the Windows endpoint VM.
# This creates the EVTX inputs expected by tool/ingest/log_parser.py.
param(
    [string]$ExportPath = 'C:\arms-logs'
)

$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Path $ExportPath -Force | Out-Null

$sysmonPath = Join-Path $ExportPath 'sysmon_events.evtx'
$securityPath = Join-Path $ExportPath 'security_events.evtx'

wevtutil epl 'Microsoft-Windows-Sysmon/Operational' $sysmonPath /ow:true
if ($LASTEXITCODE -ne 0) { throw 'Sysmon EVTX export failed.' }

wevtutil epl 'Security' $securityPath /ow:true
if ($LASTEXITCODE -ne 0) { throw 'Security EVTX export failed.' }

Get-Item -LiteralPath $sysmonPath, $securityPath | Select-Object FullName, Length
Get-FileHash -Algorithm SHA256 -LiteralPath $sysmonPath, $securityPath |
    Select-Object Path, Hash
