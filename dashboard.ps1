. (Join-Path $PSScriptRoot "helpers.ps1")

$htmlPath = Join-Path $PSScriptRoot "index.html"
$helpersPath = Join-Path $PSScriptRoot "helpers.ps1"
$port = 8787
$url = "http://localhost:$port/"

Write-Host "Loading Windscribe locations and ports (one-time startup)..." -ForegroundColor Cyan
$cachedLocations = Get-WsLocations
$cachedPorts = @{}
foreach ($pr in @("wireguard", "wstunnel", "stealth", "tcp", "udp", "ikev2")) {
    $cachedPorts[$pr] = @(Get-WsPorts $pr)
}

$state = [hashtable]::Synchronized(@{
    running = $false
    cancel  = $false
    done    = 0
    total   = 0
    stage   = "Ready"
    current = ""
    lastMsg = ""
    baseIp  = ""
    status  = (Get-WsStatus)
    results = [System.Collections.ArrayList]::Synchronized((New-Object System.Collections.ArrayList))
})

$scanScript = {
    param($state, $cfg, $portsMap, $helpersPath)
    . $helpersPath

    function Get-ProtoCombos($protos, $portMode, $portsMap) {
        $list = New-Object System.Collections.Generic.List[object]
        foreach ($proto in $protos) {
            $pList = @()
            if ($portMode -eq "default") { $pList = @("") }
            else {
                $avail = @($portsMap[$proto])
                if ($avail.Count -eq 0) { $pList = @("") }
                elseif ($portMode -eq "top3") { $pList = @($avail | Select-Object -First 3) }
                else { $pList = $avail }
            }
            foreach ($pt in $pList) { $list.Add(@{ protocol = $proto; port = $pt }) }
        }
        return $list
    }

    function Test-StopMatch($row, $stopTarget, $wantedSites) {
        if ($row.status -ne "ok") { return $false }
        if ($stopTarget -eq "any_ok") { return $true }
        if ($stopTarget -eq "all_sites") {
            if (-not $wantedSites -or $wantedSites.Count -eq 0) { return $true }
            foreach ($s in $wantedSites) {
                if (-not $row.sites[$s] -or $row.sites[$s].status -ne "ok") { return $false }
            }
            return $true
        }
        if ($stopTarget -and $stopTarget -ne "none") {
            return ($row.sites[$stopTarget] -and $row.sites[$stopTarget].status -eq "ok")
        }
        return $false
    }

    function Run-OneTest($loc, $proto, $pt, $timeoutSec, $wantedSites, $customUrl, $minSpeedMbps, $deepVerify, $baseIp) {
        $protoArg = if ($pt) { "$proto`:$pt" } else { $proto }
        $state.current = "$loc | $protoArg -> Connecting..."
        $res = Invoke-WsCli -ArgsList @("connect", $loc, $protoArg) -TimeoutSec $timeoutSec
        if ($res.TimedOut) {
            [void](Invoke-WsCli -ArgsList @("disconnect") -TimeoutSec 5)
        }
        Start-Sleep -Milliseconds 1400
        $st = Get-WsStatus
        $state.status = $st

        $rowStatus = "fail"
        $pingMs = 0
        $speedMbps = 0.0
        $stable = $false
        $note = ""
        $extIp = $st.ip
        $cc = ""
        $siteMap = @{}

        if ($st.connected) {
            $state.current = "$loc ($protoArg) -> Checking IP & route..."
            $net = Get-RealNetInfo
            if ($net.ok -and $deepVerify -and $baseIp -and $net.ip -and ($net.ip -eq $baseIp)) {
                Start-Sleep -Milliseconds 1500
                $net = Get-RealNetInfo
            }

            if (-not $net.ok) {
                $rowStatus = "no_net"
                $note = "Connected but no internet"
            }
            elseif ($deepVerify -and $baseIp -and $net.ip -and ($net.ip -eq $baseIp)) {
                $rowStatus = "ip_leak"
                $pingMs = $net.pingMs
                $extIp = $net.ip
                $cc = $net.countryCode
                $note = "Exit IP matched base IP ($baseIp)"
            }
            else {
                $pingMs = $net.pingMs
                if ($net.ip) { $extIp = $net.ip }
                $cc = $net.countryCode

                $state.current = "$loc ($protoArg) -> Speed test (1MB)..."
                $spd = Test-DownloadSpeed -MaxBytes 1048576 -MaxSec 6 -ReadTimeoutMs 3500
                if (-not $spd.ok) {
                    $rowStatus = "unstable"
                    $note = "Dropped under load ($($spd.err))"
                } else {
                    $speedMbps = [double]$spd.mbps
                    if (($wantedSites -and $wantedSites.Count -gt 0) -or $customUrl) {
                        $state.current = "$loc ($protoArg) -> Checking sites ($speedMbps Mbps)..."
                        $siteMap = Test-TargetSites -SiteIds $wantedSites -CustomUrl $customUrl -CountryCode $cc
                    }

                    $passStability = $true
                    if ($deepVerify) {
                        $state.current = "$loc ($protoArg) -> Verifying stability (2s hold)..."
                        $stab = Test-TunnelStability -WaitMs 2000
                        $state.status = $stab.status
                        if (-not $stab.stable) {
                            $passStability = $false
                            $rowStatus = "unstable"
                            $note = $stab.reason
                        }
                    }

                    if ($passStability) {
                        $stable = $true
                        if ($minSpeedMbps -gt 0 -and $speedMbps -lt $minSpeedMbps) {
                            $rowStatus = "slow"
                            $note = "Stable, below min speed ($minSpeedMbps Mbps)"
                        } else {
                            $rowStatus = "ok"
                            $note = if ($deepVerify) { "Verified" } else { "Connected" }
                        }
                    }
                }
            }
        } elseif ($res.TimedOut) {
            $rowStatus = "timeout"
            $note = "Connect timeout"
        } else {
            $note = "Connect failed"
        }

        $row = @{
            location    = $loc
            protocol    = $proto
            port        = $pt
            status      = $rowStatus
            pingMs      = $pingMs
            speedMbps   = $speedMbps
            stable      = $stable
            note        = $note
            ip          = $extIp
            countryCode = $cc
            sites       = $siteMap
            testedAt    = (Get-Date).ToString("HH:mm:ss")
        }
        [void]$state.results.Add($row)
        if ($rowStatus -eq "ok") { Save-Winner $row }
        return $row
    }

    $state.results.Clear()
    $state.done = 0
    $state.lastMsg = ""
    $wantedSites = @($cfg.sites)
    $customUrl = [string]$cfg.customUrl
    $stopTarget = [string]$cfg.stopTarget
    $timeoutSec = if ($cfg.timeoutSec) { [int]$cfg.timeoutSec } else { 15 }
    $minSpeedMbps = if ($null -ne $cfg.minSpeedMbps -and "$($cfg.minSpeedMbps)" -ne "") { [double]$cfg.minSpeedMbps } else { 2.0 }
    $deepVerify = if ($null -ne $cfg.deepVerify) { [bool]$cfg.deepVerify } else { $true }
    $stoppedEarly = $false

    $state.stage = "Preparing baseline..."
    $state.current = "Disconnecting and capturing base IP..."
    [void](Invoke-WsCli -ArgsList @("disconnect") -TimeoutSec 6)
    Start-Sleep -Milliseconds 600
    $baseNet = Get-RealNetInfo
    $baseIp = if ($baseNet.ok -and $baseNet.ip) { $baseNet.ip } else { "" }
    $state.baseIp = $baseIp

    if ($cfg.mode -eq "winners") {
        $wins = @(Load-Winners)
        $state.total = $wins.Count
        $state.stage = "Testing Saved Winners (0 / $($wins.Count))"
        foreach ($w in $wins) {
            if ($state.cancel) { $state.lastMsg = "Scan stopped by user."; break }
            $row = Run-OneTest $w.location $w.protocol ([string]$w.port) $timeoutSec $wantedSites $customUrl $minSpeedMbps $deepVerify $baseIp
            $state.done++
            $state.stage = "Testing Saved Winners ($($state.done) / $($state.total))"
            if (Test-StopMatch $row $stopTarget $wantedSites) {
                $state.lastMsg = "Target matched on $($w.location) ($($w.protocol)) at $($row.speedMbps) Mbps. Staying connected."
                $stoppedEarly = $true
                break
            }
            [void](Invoke-WsCli -ArgsList @("disconnect") -TimeoutSec 6)
            Start-Sleep -Milliseconds 400
        }
    }
    elseif ($cfg.mode -eq "smart") {
        $locs = @($cfg.locations)
        $combos = Get-ProtoCombos @($cfg.protocols) ([string]$cfg.portMode) $portsMap
        $probes = @($locs | Select-Object -First 2)
        $winningCombo = $null
        $bestSlowCombo = $null
        $bestSlowMbps = -1.0
        $testedLocs = @{}

        $state.total = $combos.Count
        foreach ($probe in $probes) {
            if ($state.cancel -or $winningCombo -or $stoppedEarly) { break }
            $state.done = 0
            $state.stage = "Stage 1: Discovering fast protocol on $probe"
            foreach ($c in $combos) {
                if ($state.cancel) { $state.lastMsg = "Scan stopped by user."; break }
                $row = Run-OneTest $probe $c.protocol $c.port $timeoutSec $wantedSites $customUrl $minSpeedMbps $deepVerify $baseIp
                $state.done++
                $state.stage = "Stage 1 ($probe): $($state.done) / $($combos.Count)"
                if ($row.status -eq "ok") {
                    $winningCombo = $c
                    $testedLocs[$probe.ToLower()] = $true
                    if (Test-StopMatch $row $stopTarget $wantedSites) {
                        $state.lastMsg = "Target matched on $probe ($($c.protocol):$($c.port)) at $($row.speedMbps) Mbps. Staying connected."
                        $stoppedEarly = $true
                    } else {
                        [void](Invoke-WsCli -ArgsList @("disconnect") -TimeoutSec 6)
                        Start-Sleep -Milliseconds 400
                    }
                    break
                }
                elseif ($row.status -eq "slow" -and $row.speedMbps -gt $bestSlowMbps) {
                    $bestSlowMbps = $row.speedMbps
                    $bestSlowCombo = $c
                }
                [void](Invoke-WsCli -ArgsList @("disconnect") -TimeoutSec 6)
                Start-Sleep -Milliseconds 350
            }
        }

        if (-not $winningCombo -and $bestSlowCombo -and -not $state.cancel) {
            $winningCombo = $bestSlowCombo
        }

        if (-not $winningCombo -and -not $state.cancel) {
            $state.lastMsg = "No stable protocol found. Try lowering Min Speed, enabling more protocols, or switching AmneziaWG preset."
        }
        elseif ($winningCombo -and -not $stoppedEarly -and -not $state.cancel) {
            $rem = @($locs | Where-Object { -not $testedLocs.ContainsKey($_.ToLower()) })
            $winLbl = if ($winningCombo.port) { "$($winningCombo.protocol):$($winningCombo.port)" } else { $winningCombo.protocol }
            $state.done = 0
            $state.total = [Math]::Max(1, $rem.Count)
            $state.stage = "Stage 2: Sweeping $($rem.Count) cities via $winLbl"
            foreach ($loc in $rem) {
                if ($state.cancel) { $state.lastMsg = "Scan stopped by user."; break }
                $row = Run-OneTest $loc $winningCombo.protocol $winningCombo.port $timeoutSec $wantedSites $customUrl $minSpeedMbps $deepVerify $baseIp
                $state.done++
                $state.stage = "Stage 2 ($winLbl): $($state.done) / $($rem.Count)"
                if (Test-StopMatch $row $stopTarget $wantedSites) {
                    $state.lastMsg = "Target matched on $loc ($winLbl) at $($row.speedMbps) Mbps. Staying connected."
                    $stoppedEarly = $true
                    break
                }
                [void](Invoke-WsCli -ArgsList @("disconnect") -TimeoutSec 6)
                Start-Sleep -Milliseconds 400
            }
        }
    }
    else {
        $combos = Get-ProtoCombos @($cfg.protocols) ([string]$cfg.portMode) $portsMap
        $tasks = New-Object System.Collections.Generic.List[object]
        foreach ($loc in @($cfg.locations)) {
            foreach ($c in $combos) { $tasks.Add(@{ loc = $loc; proto = $c.protocol; port = $c.port }) }
        }
        $state.total = $tasks.Count
        foreach ($t in $tasks) {
            if ($state.cancel) { $state.lastMsg = "Scan stopped by user."; break }
            $row = Run-OneTest $t.loc $t.proto $t.port $timeoutSec $wantedSites $customUrl $minSpeedMbps $deepVerify $baseIp
            $state.done++
            $state.stage = "Full Matrix ($($state.done) / $($state.total))"
            if (Test-StopMatch $row $stopTarget $wantedSites) {
                $state.lastMsg = "Target matched on $($t.loc) ($($t.proto)) at $($row.speedMbps) Mbps. Staying connected."
                $stoppedEarly = $true
                break
            }
            [void](Invoke-WsCli -ArgsList @("disconnect") -TimeoutSec 6)
            Start-Sleep -Milliseconds 400
        }
    }

    if (-not $state.lastMsg) { $state.lastMsg = "Scan completed." }
    $state.stage = "Done"
    $state.status = Get-WsStatus
    $state.current = ""
    $state.running = $false
}

$listener = New-Object System.Net.HttpListener
$listener.Prefixes.Add($url)
$listener.Start()
Write-Host "Dashboard v1.1.0 ready at: $url" -ForegroundColor Green
Write-Host "Idle mode is CLI-free (safe for Windscribe updates). Press Ctrl+C to stop." -ForegroundColor Yellow
Start-Process $url

function Send-Resp($res, [string]$content, [string]$type, [int]$code = 200) {
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($content)
    $res.StatusCode = $code
    $res.ContentType = $type
    $res.ContentLength64 = $bytes.Length
    $res.OutputStream.Write($bytes, 0, $bytes.Length)
    $res.Close()
}

$bgPs = $null
try {
    while ($listener.IsListening) {
        $ctxTask = $listener.GetContextAsync()
        while (-not $ctxTask.Wait(200)) {}
        $ctx = $ctxTask.Result
        $req = $ctx.Request
        $res = $ctx.Response
        $path = $req.Url.AbsolutePath

        try {
            if ($path -eq "/") {
                $htmlContent = [System.IO.File]::ReadAllText($htmlPath, [System.Text.Encoding]::UTF8)
                Send-Resp $res $htmlContent "text/html; charset=utf-8"
            }
            elseif ($path -eq "/api/init") {
                if ($req.QueryString["refresh"] -eq "1" -and -not $state.running) {
                    $state.status = Get-WsStatus
                }
                $obj = @{
                    locations = @($cachedLocations)
                    ports     = $cachedPorts
                    status    = $state.status
                    winners   = @(Load-Winners)
                    running   = $state.running
                    results   = @($state.results)
                    stage     = $state.stage
                    current   = $state.current
                    done      = $state.done
                    total     = $state.total
                    lastMsg   = $state.lastMsg
                }
                Send-Resp $res ($obj | ConvertTo-Json -Depth 8 -Compress) "application/json; charset=utf-8"
            }
            elseif ($path -eq "/api/state") {
                $obj = @{
                    running = $state.running; done = $state.done; total = $state.total
                    stage = $state.stage; current = $state.current; lastMsg = $state.lastMsg
                    baseIp = $state.baseIp; status = $state.status
                    results = @($state.results); winners = @(Load-Winners)
                }
                Send-Resp $res ($obj | ConvertTo-Json -Depth 8 -Compress) "application/json; charset=utf-8"
            }
            elseif ($path -eq "/api/status") {
                if ($req.QueryString["refresh"] -eq "1" -and -not $state.running) {
                    $state.status = Get-WsStatus
                }
                Send-Resp $res (@{ status = $state.status } | ConvertTo-Json -Depth 4 -Compress) "application/json; charset=utf-8"
            }
            elseif ($path -eq "/api/check-sites" -and $req.HttpMethod -eq "POST") {
                $sr = New-Object System.IO.StreamReader($req.InputStream, [System.Text.Encoding]::UTF8)
                $b = $sr.ReadToEnd() | ConvertFrom-Json
                $sr.Close()
                $state.status = Get-WsStatus
                $net = Get-RealNetInfo
                $spd = if ($net.ok) { Test-DownloadSpeed -MaxBytes 1048576 -MaxSec 6 -ReadTimeoutMs 3500 } else { @{ ok = $false; mbps = 0.0; err = "No internet" } }
                $sites = if ($net.ok) { Test-TargetSites -SiteIds @($b.sites) -CustomUrl ([string]$b.customUrl) -CountryCode $net.countryCode } else { @{} }
                Send-Resp $res (@{ status = $state.status; net = $net; speed = $spd; sites = $sites } | ConvertTo-Json -Depth 8 -Compress) "application/json; charset=utf-8"
            }
            elseif ($path -eq "/api/scan" -and $req.HttpMethod -eq "POST") {
                $sr = New-Object System.IO.StreamReader($req.InputStream, [System.Text.Encoding]::UTF8)
                $cfg = $sr.ReadToEnd() | ConvertFrom-Json
                $sr.Close()
                if (-not $state.running) {
                    $state.running = $true
                    $state.cancel = $false
                    if ($bgPs) { try { $bgPs.Dispose() } catch {} }
                    $bgPs = [powershell]::Create()
                    [void]$bgPs.AddScript($scanScript.ToString()).AddArgument($state).AddArgument($cfg).AddArgument($cachedPorts).AddArgument($helpersPath)
                    [void]$bgPs.BeginInvoke()
                }
                Send-Resp $res '{"started":true}' "application/json; charset=utf-8"
            }
            elseif ($path -eq "/api/stop" -and $req.HttpMethod -eq "POST") {
                $state.cancel = $true
                Send-Resp $res '{"stopping":true}' "application/json; charset=utf-8"
            }
            elseif ($path -eq "/api/disconnect" -and $req.HttpMethod -eq "POST") {
                $state.cancel = $true
                [void](Invoke-WsCli -ArgsList @("disconnect") -TimeoutSec 6)
                $state.status = Get-WsStatus
                Send-Resp $res (@{ status = $state.status } | ConvertTo-Json -Depth 4 -Compress) "application/json; charset=utf-8"
            }
            elseif ($path -eq "/api/connect" -and $req.HttpMethod -eq "POST") {
                $sr = New-Object System.IO.StreamReader($req.InputStream, [System.Text.Encoding]::UTF8)
                $c = $sr.ReadToEnd() | ConvertFrom-Json
                $sr.Close()
                [void](Invoke-WsCli -ArgsList @("disconnect") -TimeoutSec 6)
                $pArg = if ($c.port) { "$($c.protocol):$($c.port)" } else { $c.protocol }
                [void](Invoke-WsCli -ArgsList @("connect", $c.location, $pArg) -TimeoutSec 18)
                Start-Sleep -Milliseconds 1400
                $state.status = Get-WsStatus
                $net = if ($state.status.connected) { Get-RealNetInfo } else { @{ ok = $false; pingMs = 0; ip = ""; countryCode = "" } }
                $spd = if ($net.ok) { Test-DownloadSpeed -MaxBytes 1048576 -MaxSec 6 -ReadTimeoutMs 3500 } else { @{ ok = $false; mbps = 0.0 } }
                $sites = if ($net.ok) { Test-TargetSites -SiteIds @($c.sites) -CustomUrl ([string]$c.customUrl) -CountryCode $net.countryCode } else { @{} }
                $respObj = @{
                    ok          = ($net.ok -and $spd.ok)
                    pingMs      = $net.pingMs
                    speedMbps   = $spd.mbps
                    ip          = $(if ($net.ip) { $net.ip } else { $state.status.ip })
                    countryCode = $net.countryCode
                    sites       = $sites
                    status      = $state.status
                }
                Send-Resp $res ($respObj | ConvertTo-Json -Depth 8 -Compress) "application/json; charset=utf-8"
            }
            elseif ($path -eq "/api/winners/clear" -and $req.HttpMethod -eq "POST") {
                if (Test-Path (Join-Path $PSScriptRoot "winners.json")) { Remove-Item (Join-Path $PSScriptRoot "winners.json") -Force }
                Send-Resp $res '{"cleared":true}' "application/json; charset=utf-8"
            }
            else {
                Send-Resp $res '{"error":"Not found"}' "application/json; charset=utf-8" 404
            }
        } catch {
            try {
                Send-Resp $res (@{ error = $_.Exception.Message } | ConvertTo-Json -Compress) "application/json; charset=utf-8" 500
            } catch {}
        }
    }
} finally {
    $state.cancel = $true
    $listener.Stop()
    if ($bgPs) { try { $bgPs.Dispose() } catch {} }
}
