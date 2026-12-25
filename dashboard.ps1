. (Join-Path $PSScriptRoot "helpers.ps1")

$htmlPath = Join-Path $PSScriptRoot "index.html"
$helpersPath = Join-Path $PSScriptRoot "helpers.ps1"
$port = 8787
$url = "http://localhost:$port/"

Write-Host "Loading Windscribe locations and ports..." -ForegroundColor Cyan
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

    function Run-OneTest($loc, $proto, $pt, $timeoutSec, $wantedSites, $customUrl) {
        $protoArg = if ($pt) { "$proto`:$pt" } else { $proto }
        $state.current = "$loc | $protoArg"
        $res = Invoke-WsCli -ArgsList @("connect", $loc, $protoArg) -TimeoutSec $timeoutSec
        if ($res.TimedOut) {
            [void](Invoke-WsCli -ArgsList @("disconnect") -TimeoutSec 5)
        }
        Start-Sleep -Milliseconds 800
        $st = Get-WsStatus
        $state.status = $st

        $rowStatus = "fail"
        $pingMs = 0
        $extIp = $st.ip
        $cc = ""
        $siteMap = @{}

        if ($st.connected) {
            $state.current = "$loc ($protoArg) -> Testing internet & target sites..."
            $net = Get-RealNetInfo
            if ($net.ok) {
                $rowStatus = "ok"
                $pingMs = $net.pingMs
                if ($net.ip) { $extIp = $net.ip }
                $cc = $net.countryCode
                if (($wantedSites -and $wantedSites.Count -gt 0) -or $customUrl) {
                    $siteMap = Test-TargetSites -SiteIds $wantedSites -CustomUrl $customUrl -CountryCode $cc
                }
            } else {
                $rowStatus = "no_net"
            }
        } elseif ($res.TimedOut) {
            $rowStatus = "timeout"
        }

        $row = @{
            location    = $loc
            protocol    = $proto
            port        = $pt
            status      = $rowStatus
            pingMs      = $pingMs
            ip          = $extIp
            countryCode = $cc
            sites       = $siteMap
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
    $timeoutSec = [int]$cfg.timeoutSec
    $stoppedEarly = $false

    [void](Invoke-WsCli -ArgsList @("disconnect") -TimeoutSec 6)
    Start-Sleep -Milliseconds 400

    if ($cfg.mode -eq "winners") {
        $wins = @(Load-Winners)
        $state.total = $wins.Count
        $state.stage = "Testing Saved Winners (0 / $($wins.Count))"
        foreach ($w in $wins) {
            if ($state.cancel) { $state.lastMsg = "Scan stopped by user."; break }
            $row = Run-OneTest $w.location $w.protocol ([string]$w.port) $timeoutSec $wantedSites $customUrl
            $state.done++
            $state.stage = "Testing Saved Winners ($($state.done) / $($state.total))"
            if (Test-StopMatch $row $stopTarget $wantedSites) {
                $state.lastMsg = "Target matched on $($w.location) ($($w.protocol)). Staying connected."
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
        $testedLocs = @{}

        $state.total = $combos.Count
        foreach ($probe in $probes) {
            if ($state.cancel -or $winningCombo -or $stoppedEarly) { break }
            $state.done = 0
            $state.stage = "Stage 1: Discovering protocol on $probe"
            foreach ($c in $combos) {
                if ($state.cancel) { $state.lastMsg = "Scan stopped by user."; break }
                $row = Run-OneTest $probe $c.protocol $c.port $timeoutSec $wantedSites $customUrl
                $state.done++
                $state.stage = "Stage 1 ($probe): $($state.done) / $($combos.Count)"
                if ($row.status -eq "ok") {
                    $winningCombo = $c
                    $testedLocs[$probe.ToLower()] = $true
                    if (Test-StopMatch $row $stopTarget $wantedSites) {
                        $state.lastMsg = "Target matched on $probe ($($c.protocol):$($c.port)). Staying connected."
                        $stoppedEarly = $true
                    } else {
                        [void](Invoke-WsCli -ArgsList @("disconnect") -TimeoutSec 6)
                        Start-Sleep -Milliseconds 400
                    }
                    break
                }
                [void](Invoke-WsCli -ArgsList @("disconnect") -TimeoutSec 6)
                Start-Sleep -Milliseconds 350
            }
        }

        if (-not $winningCombo -and -not $state.cancel) {
            $state.lastMsg = "No selected protocol connected. Enable additional protocols or switch AmneziaWG preset in Windscribe app."
        }
        elseif ($winningCombo -and -not $stoppedEarly -and -not $state.cancel) {
            $rem = @($locs | Where-Object { -not $testedLocs.ContainsKey($_.ToLower()) })
            $winLbl = if ($winningCombo.port) { "$($winningCombo.protocol):$($winningCombo.port)" } else { $winningCombo.protocol }
            $state.done = 0
            $state.total = [Math]::Max(1, $rem.Count)
            $state.stage = "Stage 2: Sweeping $($rem.Count) cities via $winLbl"
            foreach ($loc in $rem) {
                if ($state.cancel) { $state.lastMsg = "Scan stopped by user."; break }
                $row = Run-OneTest $loc $winningCombo.protocol $winningCombo.port $timeoutSec $wantedSites $customUrl
                $state.done++
                $state.stage = "Stage 2 ($winLbl): $($state.done) / $($rem.Count)"
                if (Test-StopMatch $row $stopTarget $wantedSites) {
                    $state.lastMsg = "Target matched on $loc ($winLbl). Staying connected."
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
            $row = Run-OneTest $t.loc $t.proto $t.port $timeoutSec $wantedSites $customUrl
            $state.done++
            $state.stage = "Full Matrix ($($state.done) / $($state.total))"
            if (Test-StopMatch $row $stopTarget $wantedSites) {
                $state.lastMsg = "Target matched on $($t.loc) ($($t.proto)). Staying connected."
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
Write-Host "Dashboard ready at: $url" -ForegroundColor Green
Write-Host "Close this window or press Ctrl+C to stop." -ForegroundColor Yellow
Start-Process $url

function Send-Resp($res, [string]$content, [string]$type) {
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($content)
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

        if ($path -eq "/") {
            $htmlContent = [System.IO.File]::ReadAllText($htmlPath, [System.Text.Encoding]::UTF8)
            Send-Resp $res $htmlContent "text/html; charset=utf-8"
        }
        elseif ($path -eq "/api/init") {
            $state.status = Get-WsStatus
            $obj = @{ locations = @($cachedLocations); ports = $cachedPorts; status = $state.status; winners = @(Load-Winners) }
            Send-Resp $res ($obj | ConvertTo-Json -Depth 8 -Compress) "application/json; charset=utf-8"
        }
        elseif ($path -eq "/api/state") {
            $obj = @{
                running = $state.running; done = $state.done; total = $state.total
                stage = $state.stage; current = $state.current; lastMsg = $state.lastMsg
                status = $state.status; results = @($state.results); winners = @(Load-Winners)
            }
            Send-Resp $res ($obj | ConvertTo-Json -Depth 8 -Compress) "application/json; charset=utf-8"
        }
        elseif ($path -eq "/api/status") {
            $state.status = Get-WsStatus
            Send-Resp $res (@{ status = $state.status } | ConvertTo-Json -Depth 4 -Compress) "application/json; charset=utf-8"
        }
        elseif ($path -eq "/api/check-sites" -and $req.HttpMethod -eq "POST") {
            $sr = New-Object System.IO.StreamReader($req.InputStream, [System.Text.Encoding]::UTF8)
            $b = $sr.ReadToEnd() | ConvertFrom-Json
            $sr.Close()
            $state.status = Get-WsStatus
            $net = Get-RealNetInfo
            $sites = if ($net.ok) { Test-TargetSites -SiteIds @($b.sites) -CustomUrl ([string]$b.customUrl) -CountryCode $net.countryCode } else { @{} }
            Send-Resp $res (@{ status = $state.status; net = $net; sites = $sites } | ConvertTo-Json -Depth 8 -Compress) "application/json; charset=utf-8"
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
            Start-Sleep -Milliseconds 800
            $state.status = Get-WsStatus
            $net = if ($state.status.connected) { Get-RealNetInfo } else { @{ ok = $false; pingMs = 0; ip = ""; countryCode = "" } }
            $sites = if ($net.ok) { Test-TargetSites -SiteIds @($c.sites) -CustomUrl ([string]$c.customUrl) -CountryCode $net.countryCode } else { @{} }
            $respObj = @{ ok = $net.ok; pingMs = $net.pingMs; ip = $(if ($net.ip) { $net.ip } else { $state.status.ip }); countryCode = $net.countryCode; sites = $sites; status = $state.status }
            Send-Resp $res ($respObj | ConvertTo-Json -Depth 8 -Compress) "application/json; charset=utf-8"
        }
        elseif ($path -eq "/api/winners/clear" -and $req.HttpMethod -eq "POST") {
            if (Test-Path (Join-Path $PSScriptRoot "winners.json")) { Remove-Item (Join-Path $PSScriptRoot "winners.json") -Force }
            Send-Resp $res '{"cleared":true}' "application/json; charset=utf-8"
        }
        else {
            $res.StatusCode = 404
            $res.Close()
        }
    }
} finally {
    $state.cancel = $true
    $listener.Stop()
    if ($bgPs) { try { $bgPs.Dispose() } catch {} }
}
