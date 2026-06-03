# ARMS Platform - Endpoint Log Export Script
# Run this on the Windows VM to export logs to the shared folder
# Usage: powershell -ExecutionPolicy Bypass -File export-logs.ps1

param(
    [string]$ExportPath = "C:\arms-logs",
    [int]$HoursBack = 24
)

Write-Host "=== ARMS Endpoint Log Export ===" -ForegroundColor Cyan
Write-Host "Export path: $ExportPath"
Write-Host "Collecting last $HoursBack hours of events"
Write-Host ""

New-Item -ItemType Directory -Path $ExportPath -Force | Out-Null

$startTime = (Get-Date).AddHours(-$HoursBack)

# ── Export Sysmon Events ──
Write-Host "Exporting Sysmon events..." -ForegroundColor Yellow
try {
    $sysmonEvents = Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 10000 -ErrorAction Stop |
        Where-Object { $_.TimeCreated -ge $startTime } |
        ForEach-Object {
            [PSCustomObject]@{
                TimeCreated = $_.TimeCreated.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ")
                EventId     = $_.Id
                Level       = $_.LevelDisplayName
                Message     = $_.Message
                MachineName = $_.MachineName
                UserId      = $_.UserId
                ProcessId   = $_.ProcessId
            }
        }
    $sysmonEvents | ConvertTo-Json -Depth 5 | Out-File "$ExportPath\sysmon_events.json" -Encoding UTF8
    Write-Host "  Sysmon: $($sysmonEvents.Count) events exported" -ForegroundColor Green
} catch {
    Write-Host "  Sysmon: No events found or log not available" -ForegroundColor Red
}

# ── Export Security Events ──
Write-Host "Exporting Security events..." -ForegroundColor Yellow
try {
    $secEvents = Get-WinEvent -LogName "Security" -MaxEvents 5000 -ErrorAction Stop |
        Where-Object { $_.TimeCreated -ge $startTime } |
        ForEach-Object {
            [PSCustomObject]@{
                TimeCreated = $_.TimeCreated.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ")
                EventId     = $_.Id
                Level       = $_.LevelDisplayName
                Message     = $_.Message
                MachineName = $_.MachineName
            }
        }
    $secEvents | ConvertTo-Json -Depth 5 | Out-File "$ExportPath\security_events.json" -Encoding UTF8
    Write-Host "  Security: $($secEvents.Count) events exported" -ForegroundColor Green
} catch {
    Write-Host "  Security: No events found or access denied" -ForegroundColor Red
}

# ── Export System Events ──
Write-Host "Exporting System events..." -ForegroundColor Yellow
try {
    $sysEvents = Get-WinEvent -LogName "System" -MaxEvents 2000 -ErrorAction Stop |
        Where-Object { $_.TimeCreated -ge $startTime } |
        ForEach-Object {
            [PSCustomObject]@{
                TimeCreated = $_.TimeCreated.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ")
                EventId     = $_.Id
                Level       = $_.LevelDisplayName
                Message     = $_.Message
                MachineName = $_.MachineName
            }
        }
    $sysEvents | ConvertTo-Json -Depth 5 | Out-File "$ExportPath\system_events.json" -Encoding UTF8
    Write-Host "  System: $($sysEvents.Count) events exported" -ForegroundColor Green
} catch {
    Write-Host "  System: No events found" -ForegroundColor Red
}

# ── Export PowerShell Events ──
Write-Host "Exporting PowerShell events..." -ForegroundColor Yellow
try {
    $psEvents = Get-WinEvent -LogName "Microsoft-Windows-PowerShell/Operational" -MaxEvents 2000 -ErrorAction Stop |
        Where-Object { $_.TimeCreated -ge $startTime } |
        ForEach-Object {
            [PSCustomObject]@{
                TimeCreated = $_.TimeCreated.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ")
                EventId     = $_.Id
                Level       = $_.LevelDisplayName
                Message     = $_.Message
                MachineName = $_.MachineName
            }
        }
    $psEvents | ConvertTo-Json -Depth 5 | Out-File "$ExportPath\powershell_events.json" -Encoding UTF8
    Write-Host "  PowerShell: $($psEvents.Count) events exported" -ForegroundColor Green
} catch {
    Write-Host "  PowerShell: No events found" -ForegroundColor Red
}

Write-Host ""
Write-Host "=== Export complete ===" -ForegroundColor Cyan
Write-Host "Files in ${ExportPath}:"
Get-ChildItem $ExportPath -Filter "*.json" | ForEach-Object {
    Write-Host "  $($_.Name) - $([math]::Round($_.Length/1KB, 1)) KB"
}
