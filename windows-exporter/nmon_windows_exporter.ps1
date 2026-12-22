<#
.SYNOPSIS
  N-Monitor Windows Exporter — Lightweight, zero-dependency Windows telemetry agent.
.DESCRIPTION
  Exposes CPU, Memory, Disks, Windows Services (Win32_Service), Processes,
  TCP/UDP listening ports & connection states, and Network Interfaces over
  HTTP/HTTPS on port 9182 with Bearer Token authentication.
#>
param(
    [int]$Port = 9182,
    [string]$Token = "",
    [string]$AllowedIPs = "",
    [switch]$UseHttps,
    [string]$ConfigPath = "C:\ProgramData\NMonitorExporter\config.json"
)

$ErrorActionPreference = "Stop"

if (Test-Path $ConfigPath) {
    try {
        $cfg = Get-Content $ConfigPath -Raw | ConvertFrom-Json
        if ($cfg.port) { $Port = [int]$cfg.port }
        if ($cfg.token -and -not $Token) { $Token = [string]$cfg.token }
        if ($cfg.allowed_ips -and -not $AllowedIPs) { $AllowedIPs = [string]$cfg.allowed_ips }
        if ($null -ne $cfg.use_https) { $UseHttps = [bool]$cfg.use_https }
    } catch {
        Write-Warning "Failed to read config file at ${ConfigPath}: $_"
    }
}

$AllowedIpList = @()
if ($AllowedIPs) {
    $AllowedIpList = $AllowedIPs.Split(",") | ForEach-Object { $_.Trim() } | Where-Object { $_ }
}

function Test-ConstantTimeEquals([string]$a, [string]$b) {
    if ($null -eq $a -or $null -eq $b) { return $false }
    $ba = [System.Text.Encoding]::UTF8.GetBytes($a)
    $bb = [System.Text.Encoding]::UTF8.GetBytes($b)
    if ($ba.Length -ne $bb.Length) { return $false }
    $diff = 0
    for ($i = 0; $i -lt $ba.Length; $i++) { $diff = $diff -bor ($ba[$i] -bxor $bb[$i]) }
    return ($diff -eq 0)
}

function Get-WindowsTelemetry {
    $nowUtc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    $cs = Get-CimInstance Win32_ComputerSystem
    $os = Get-CimInstance Win32_OperatingSystem
    $procs = @(Get-CimInstance Win32_Processor)

    $uptimeSec = [int][Math]::Max(0, ((Get-Date) - $os.LastBootUpTime).TotalSeconds)
    $cores = ($procs | Measure-Object -Property NumberOfLogicalProcessors -Sum).Sum
    if (-not $cores -or $cores -lt 1) { $cores = [Environment]::ProcessorCount }

    $cpuPct = 0.0
    try {
        $perfTotal = Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter "Name='_Total'" -ErrorAction SilentlyContinue
        if ($perfTotal -and $null -ne $perfTotal.PercentProcessorTime) {
            $cpuPct = [Math]::Round([double]$perfTotal.PercentProcessorTime, 1)
        } else {
            $avgLoad = ($procs | Where-Object { $null -ne $_.LoadPercentage } | Measure-Object -Property LoadPercentage -Average).Average
            if ($null -ne $avgLoad) { $cpuPct = [Math]::Round([double]$avgLoad, 1) }
        }
    } catch {
        $avgLoad = ($procs | Where-Object { $null -ne $_.LoadPercentage } | Measure-Object -Property LoadPercentage -Average).Average
        if ($null -ne $avgLoad) { $cpuPct = [Math]::Round([double]$avgLoad, 1) }
    }

    $memTotalKb = [double]$os.TotalVisibleMemorySize
    $memFreeKb = [double]$os.FreePhysicalMemory
    $memUsedKb = [Math]::Max(0.0, $memTotalKb - $memFreeKb)
    $memTotalGb = [Math]::Round($memTotalKb / 1048576.0, 2)
    $memUsedGb = [Math]::Round($memUsedKb / 1048576.0, 2)
    $memPct = if ($memTotalKb -gt 0) { [Math]::Round(($memUsedKb / $memTotalKb) * 100.0, 1) } else { 0.0 }

    $disks = @()
    foreach ($d in (Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3")) {
        $totB = [double]$d.Size
        $freeB = [double]$d.FreeSpace
        if ($totB -le 0) { continue }
        $usedB = [Math]::Max(0.0, $totB - $freeB)
        $mountName = "$($d.DeviceID)\"
        $disks += [ordered]@{
            mount = $mountName
            label = [string]$d.VolumeName
            used_gb = [Math]::Round($usedB / 1073741824.0, 2)
            total_gb = [Math]::Round($totB / 1073741824.0, 2)
            percent = [Math]::Round(($usedB / $totB) * 100.0, 1)
        }
    }

    $services = @()
    foreach ($s in (Get-CimInstance Win32_Service)) {
        $services += [ordered]@{
            name = [string]$s.Name
            display_name = [string]$s.DisplayName
            state = [string]$s.State
            start_mode = [string]$s.StartMode
            pid = [int]$s.ProcessId
        }
    }

    $procList = @()
    foreach ($p in (Get-CimInstance Win32_Process | Select-Object -First 400)) {
        $cpuSec = [Math]::Round(([double]$p.KernelModeTime + [double]$p.UserModeTime) / 10000000.0, 1)
        $memMb = [Math]::Round([double]$p.WorkingSetSize / 1048576.0, 1)
        $procList += [ordered]@{
            pid = [int]$p.ProcessId
            name = [string]$p.Name
            cpu_sec = $cpuSec
            mem_mb = $memMb
        }
    }

    $tcpConns = @(Get-NetTCPConnection -ErrorAction SilentlyContinue)
    $tcpStates = [ordered]@{
        established = 0
        listen = 0
        close_wait = 0
        syn_recv = 0
        time_wait = 0
    }
    $portMap = @{}
    $listenPorts = New-Object System.Collections.Generic.HashSet[int]
    foreach ($c in $tcpConns) {
        $lp = [int]$c.LocalPort
        if ($lp -le 0 -or $lp -gt 65535) { continue }
        if (-not $portMap.ContainsKey($lp)) {
            $portMap[$lp] = @{ listen = 0; established = 0; close_wait = 0; syn_recv = 0 }
        }
        $st = [string]$c.State
        switch ($st) {
            "Listen" {
                $portMap[$lp].listen++
                [void]$listenPorts.Add($lp)
            }
            "Established" {
                $portMap[$lp].established++
                $tcpStates.established++
            }
            "CloseWait" {
                $portMap[$lp].close_wait++
                $tcpStates.close_wait++
            }
            "SynReceived" {
                $portMap[$lp].syn_recv++
                $tcpStates.syn_recv++
            }
            "TimeWait" {
                $tcpStates.time_wait++
            }
        }
    }
    $tcpStates.listen = $listenPorts.Count

    $tcpPorts = @()
    foreach ($k in ($portMap.Keys | Sort-Object)) {
        $v = $portMap[$k]
        if ($v.listen -gt 0 -or $v.established -gt 0 -or $v.close_wait -gt 0) {
            $tcpPorts += [ordered]@{
                port = [int]$k
                listen = [int]$v.listen
                established = [int]$v.established
                close_wait = [int]$v.close_wait
                syn_recv = [int]$v.syn_recv
            }
        }
    }

    $udpPorts = @((Get-NetUDPEndpoint -ErrorAction SilentlyContinue | Select-Object -ExpandProperty LocalPort -Unique | Sort-Object))

    $interfaces = @()
    $ipByIdx = @{}
    foreach ($ip in (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue)) {
        if ($ip.IPAddress -and $ip.IPAddress -ne "127.0.0.1") {
            if (-not $ipByIdx.ContainsKey($ip.InterfaceIndex)) { $ipByIdx[$ip.InterfaceIndex] = @() }
            $ipByIdx[$ip.InterfaceIndex] += [string]$ip.IPAddress
        }
    }
    foreach ($nic in (Get-NetAdapter -ErrorAction SilentlyContinue)) {
        $stObj = Get-NetAdapterStatistics -Name $nic.Name -ErrorAction SilentlyContinue
        $speedMbps = 0
        try {
            if ($nic.LinkSpeed) {
                $ls = [string]$nic.LinkSpeed
                if ($ls -match "([\d\.]+)\s*Gbps") { $speedMbps = [int]([double]$Matches[1] * 1000) }
                elseif ($ls -match "([\d\.]+)\s*Mbps") { $speedMbps = [int][double]$Matches[1] }
            }
        } catch {}
        $oper = if ([string]$nic.Status -eq "Up") { "up" } else { "down" }
        $ips = if ($ipByIdx.ContainsKey($nic.ifIndex)) { $ipByIdx[$nic.ifIndex] } else { @() }
        $interfaces += [ordered]@{
            index = [string]$nic.ifIndex
            name = [string]$nic.Name
            descr = [string]$nic.InterfaceDescription
            mac = [string]$nic.MacAddress
            ips = $ips
            speed_mbps = $speedMbps
            admin_status = $oper
            oper_status = $oper
            in_bytes = if ($stObj) { [int64]$stObj.ReceivedBytes } else { 0 }
            out_bytes = if ($stObj) { [int64]$stObj.SentBytes } else { 0 }
        }
    }

    return [ordered]@{
        exporter = "n-monitor-windows-exporter"
        exporter_version = "1.0.0"
        collected_at_utc = $nowUtc
        hostname = [string]$cs.Name
        os_caption = [string]$os.Caption
        os_version = [string]$os.Version
        uptime_seconds = $uptimeSec
        cpu_cores = [int]$cores
        cpu_percent = $cpuPct
        memory_percent = $memPct
        memory_used_gb = $memUsedGb
        memory_total_gb = $memTotalGb
        disks = $disks
        services = $services
        processes = $procList
        tcp_states = $tcpStates
        tcp_ports = $tcpPorts
        udp_ports = $udpPorts
        interfaces = $interfaces
    }
}

function Format-PrometheusMetrics($data) {
    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add("# HELP windows_cpu_usage_percent Total CPU utilization percentage")
    $lines.Add("# TYPE windows_cpu_usage_percent gauge")
    $lines.Add("windows_cpu_usage_percent $($data.cpu_percent)")
    $lines.Add("# HELP windows_memory_usage_percent Physical memory utilization percentage")
    $lines.Add("# TYPE windows_memory_usage_percent gauge")
    $lines.Add("windows_memory_usage_percent $($data.memory_percent)")
    $lines.Add("# HELP windows_system_uptime_seconds System uptime in seconds")
    $lines.Add("# TYPE windows_system_uptime_seconds counter")
    $lines.Add("windows_system_uptime_seconds $($data.uptime_seconds)")
    $lines.Add("# HELP windows_tcp_connections_established Current established TCP connections")
    $lines.Add("# TYPE windows_tcp_connections_established gauge")
    $lines.Add("windows_tcp_connections_established $($data.tcp_states.established)")
    foreach ($d in $data.disks) {
        $mEsc = ($d.mount -replace '\\', '\\')
        $lines.Add("windows_logical_disk_usage_percent{mount=`"$mEsc`"} $($d.percent)")
    }
    return ($lines -join "`n") + "`n"
}

$scheme = if ($UseHttps) { "https" } else { "http" }
$prefix = "${scheme}://+:${Port}/"
$listener = New-Object System.Net.HttpListener
$listener.Prefixes.Add($prefix)
$listener.Start()
Write-Host "N-Monitor Windows Exporter listening on $prefix (Auth: $(if ($Token) { 'Bearer Token' } else { 'Open' }))"

try {
    while ($listener.IsListening) {
        $ctx = $listener.GetContext()
        $req = $ctx.Request
        $resp = $ctx.Response
        try {
            $remoteIp = $req.RemoteEndPoint.Address.IPAddressToString
            if ($AllowedIpList.Count -gt 0 -and ($AllowedIpList -notcontains $remoteIp) -and $remoteIp -ne "127.0.0.1" -and $remoteIp -ne "::1") {
                $resp.StatusCode = 403
                $buf = [System.Text.Encoding]::UTF8.GetBytes('{"error":"Forbidden source IP"}')
                $resp.ContentType = "application/json"
                $resp.OutputStream.Write($buf, 0, $buf.Length)
                $resp.Close()
                continue
            }

            if ($Token) {
                $authHdr = $req.Headers["Authorization"]
                $xHdr = $req.Headers["X-NMon-Token"]
                $supplied = ""
                if ($authHdr -and $authHdr -match "^Bearer\s+(.+)$") {
                    $supplied = $Matches[1].Trim()
                } elseif ($xHdr) {
                    $supplied = $xHdr.Trim()
                }
                if (-not (Test-ConstantTimeEquals $supplied $Token)) {
                    $resp.StatusCode = 401
                    $buf = [System.Text.Encoding]::UTF8.GetBytes('{"error":"Unauthorized: invalid or missing Bearer token"}')
                    $resp.ContentType = "application/json"
                    $resp.OutputStream.Write($buf, 0, $buf.Length)
                    $resp.Close()
                    continue
                }
            }

            $path = $req.Url.AbsolutePath.TrimEnd("/")
            if ($path -eq "" -or $path -eq "/health") {
                $body = ([ordered]@{
                    status = "ok"
                    exporter = "n-monitor-windows-exporter"
                    version = "1.0.0"
                    hostname = $env:COMPUTERNAME
                } | ConvertTo-Json -Compress)
                $resp.StatusCode = 200
                $resp.ContentType = "application/json; charset=utf-8"
            } elseif ($path -eq "/metrics.json") {
                $data = Get-WindowsTelemetry
                $body = ($data | ConvertTo-Json -Depth 6 -Compress)
                $resp.StatusCode = 200
                $resp.ContentType = "application/json; charset=utf-8"
            } elseif ($path -eq "/metrics") {
                $data = Get-WindowsTelemetry
                $body = Format-PrometheusMetrics $data
                $resp.StatusCode = 200
                $resp.ContentType = "text/plain; version=0.0.4; charset=utf-8"
            } else {
                $resp.StatusCode = 404
                $body = '{"error":"Not found. Use /health, /metrics.json, or /metrics"}'
                $resp.ContentType = "application/json"
            }
            $buf = [System.Text.Encoding]::UTF8.GetBytes($body)
            $resp.OutputStream.Write($buf, 0, $buf.Length)
        } catch {
            try {
                $resp.StatusCode = 500
                $errBuf = [System.Text.Encoding]::UTF8.GetBytes((@{ error = $_.Exception.Message } | ConvertTo-Json -Compress))
                $resp.ContentType = "application/json"
                $resp.OutputStream.Write($errBuf, 0, $errBuf.Length)
            } catch {}
        } finally {
            try { $resp.Close() } catch {}
        }
    }
} finally {
    $listener.Stop()
}
