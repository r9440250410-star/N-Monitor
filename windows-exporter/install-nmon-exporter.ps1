<#
.SYNOPSIS
  Installs and starts the N-Monitor Windows Exporter as a SYSTEM Scheduled Task.
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\install-nmon-exporter.ps1 -NMonitorServerIP "16.113.197.171"
#>
param(
    [string]$NMonitorServerIP = "",
    [int]$Port = 9182,
    [string]$Token = ""
)

$ErrorActionPreference = "Stop"

$InstallDir = "C:\ProgramData\NMonitorExporter"
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

$SrcScript = Join-Path $PSScriptRoot "nmon_windows_exporter.ps1"
$DstScript = Join-Path $InstallDir "nmon_windows_exporter.ps1"
if (-not (Test-Path $SrcScript)) {
    throw "nmon_windows_exporter.ps1 not found next to installer."
}
Copy-Item -Path $SrcScript -Destination $DstScript -Force

if (-not $Token) {
    $bytes = New-Object byte[] 24
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $Token = "nmon_win_" + ([Convert]::ToBase64String($bytes) -replace '[^A-Za-z0-9]', '').Substring(0, 24)
}

$cfg = [ordered]@{
    port = $Port
    token = $Token
    allowed_ips = $NMonitorServerIP
    use_https = $false
}
$CfgPath = Join-Path $InstallDir "config.json"
$cfg | ConvertTo-Json | Set-Content -Path $CfgPath -Encoding UTF8

# Windows Firewall rule for TCP 9182
$RuleName = "N-Monitor Windows Exporter (TCP $Port)"
Remove-NetFirewallRule -DisplayName $RuleName -ErrorAction SilentlyContinue
if ($NMonitorServerIP) {
    New-NetFirewallRule -DisplayName $RuleName -Direction Inbound -Protocol TCP -LocalPort $Port -RemoteAddress $NMonitorServerIP -Action Allow | Out-Null
} else {
    New-NetFirewallRule -DisplayName $RuleName -Direction Inbound -Protocol TCP -LocalPort $Port -Action Allow | Out-Null
}

# Register Scheduled Task running as SYSTEM at startup
$TaskName = "NMonitorWindowsExporter"
Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
$Action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$DstScript`""
$Trigger = New-ScheduledTaskTrigger -AtStartup
$Principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 5 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit (New-TimeSpan -Days 0)
Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Principal $Principal -Settings $Settings | Out-Null
Start-ScheduledTask -TaskName $TaskName

Write-Host ""
Write-Host "==========================================================" -ForegroundColor Green
Write-Host " N-Monitor Windows Exporter Installed & Running!" -ForegroundColor Green
Write-Host "==========================================================" -ForegroundColor Green
Write-Host " Port        : $Port (TCP)"
Write-Host " Bearer Token: $Token" -ForegroundColor Cyan
Write-Host " Allowed IP  : $(if ($NMonitorServerIP) { $NMonitorServerIP } else { 'Any (set -NMonitorServerIP to restrict)' })"
Write-Host " Health URL  : http://localhost:${Port}/health"
Write-Host "==========================================================" -ForegroundColor Green
