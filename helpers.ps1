try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor 12288 }
catch { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 }
[Net.ServicePointManager]::MaxServicePointIdleTime = 2000

$script:WsExe = "C:\Program Files\Windscribe\windscribe-cli.exe"
$script:WinnersFile = Join-Path $PSScriptRoot "winners.json"

function Invoke-WsCli {
    param([string[]]$ArgsList, [int]$TimeoutSec = 15)
    if (-not (Test-Path $script:WsExe)) {
        return @{ TimedOut = $false; ExitCode = -1; Output = ""; Error = "windscribe-cli.exe not found" }
    }
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $script:WsExe
    $escaped = $ArgsList | ForEach-Object { if ($_ -match '\s') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ } }
    $psi.Arguments = ($escaped -join ' ')
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8
    $p = New-Object System.Diagnostics.Process
    $p.StartInfo = $psi
    try {
        [void]$p.Start()
        $oTask = $p.StandardOutput.ReadToEndAsync()
        $eTask = $p.StandardError.ReadToEndAsync()
        if (-not $p.WaitForExit($TimeoutSec * 1000)) {
            try { $p.Kill() } catch {}
            return @{ TimedOut = $true; ExitCode = -1; Output = ""; Error = "Timeout" }
        }
        $p.WaitForExit()
        return @{
            TimedOut = $false
            ExitCode = $p.ExitCode
            Output   = $oTask.GetAwaiter().GetResult()
            Error    = $eTask.GetAwaiter().GetResult()
        }
    } catch {
        return @{ TimedOut = $false; ExitCode = -1; Output = ""; Error = $_.Exception.Message }
    } finally {
        if ($p) { try { $p.Dispose() } catch {} }
    }
}

function Get-WsStatus {
    $r = Invoke-WsCli -ArgsList @("status") -TimeoutSec 8
    $info = @{ connected = $false; connection = "Disconnected"; ip = ""; internet = "Unknown" }
    foreach ($line in ($r.Output -split "`r?`n")) {
        if ($line -match '^\s*Connection:\s*(.+)$') {
            $info.connection = $Matches[1].Trim()
            $info.connected = ($info.connection -match '^Connected')
        }
        if ($line -match '^\s*IP:\s*(.+)$') { $info.ip = $Matches[1].Trim() }
        if ($line -match '^\s*Internet:\s*(.+)$') { $info.internet = $Matches[1].Trim() }
    }
    return $info
}

function Get-WsPorts([string]$proto) {
    $r = Invoke-WsCli -ArgsList @("ports", $proto) -TimeoutSec 8
    $list = New-Object System.Collections.Generic.List[string]
    foreach ($line in ($r.Output -split "`r?`n")) {
        if ($line -match '^(cli:|spdlog)') { continue }
        foreach ($m in [regex]::Matches($line, '\b\d{2,5}\b')) {
            $n = [int]$m.Value
            if ($n -ge 1 -and $n -le 65535 -and -not $list.Contains($m.Value)) { $list.Add($m.Value) }
        }
    }
    return $list.ToArray()
}

function Get-WsLocations {
    $r = Invoke-WsCli -ArgsList @("locations") -TimeoutSec 10
    $seen = @{}
    $locs = New-Object System.Collections.Generic.List[object]
    $locs.Add(@{ key = "best"; label = "Best Location (Auto)" })
    $seen["best"] = $true
    foreach ($line in ($r.Output -split "`r?`n")) {
        $t = $line.Trim()
        if (-not $t -or $t -match '^(cli:|spdlog|Best Location)') { continue }
        if ($t -match '^([^-]+?)\s+-\s+([^-]+?)\s+-\s+(.+)$') {
            $country = $Matches[1].Trim()
            $city = $Matches[2].Trim()
            $k = $city.ToLower()
            if (-not $seen.ContainsKey($k)) {
                $seen[$k] = $true
                $locs.Add(@{ key = $city; label = "$country - $city" })
            }
        }
    }
    return $locs.ToArray()
}

function Invoke-HttpProbe {
    param([string]$Url, [int]$TimeoutMs = 5500)
    $out = @{ reachable = $false; statusCode = 0; finalUrl = $Url; body = ""; cfChallenge = $false; err = "" }
    $req = $null
    $resp = $null
    try {
        $req = [System.Net.HttpWebRequest]::Create($Url)
        $req.Method = "GET"
        $req.Timeout = $TimeoutMs
        $req.ReadWriteTimeout = $TimeoutMs
        $req.KeepAlive = $false
        $req.ServicePoint.ConnectionLeaseTimeout = 0
        $req.AllowAutoRedirect = $true
        $req.MaximumAutomaticRedirections = 5
        $req.UserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
        $req.Accept = "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8"
        $req.Headers.Add("Accept-Language", "en-US,en;q=0.9")
        $req.Headers.Add("Cache-Control", "no-cache")

        $resp = $req.GetResponse()
        $out.reachable = $true
        $out.statusCode = [int]$resp.StatusCode
        $out.finalUrl = $resp.ResponseUri.AbsoluteUri
        if ($resp.Headers["cf-mitigated"] -match 'challenge') { $out.cfChallenge = $true }
        $sr = New-Object System.IO.StreamReader($resp.GetResponseStream(), [System.Text.Encoding]::UTF8)
        try {
            $buf = New-Object char[] 16384
            $read = $sr.Read($buf, 0, $buf.Length)
            if ($read -gt 0) { $out.body = New-Object string($buf, 0, $read) }
        } finally { $sr.Close() }
    } catch [System.Net.WebException] {
        $errResp = $_.Exception.Response
        if ($errResp -ne $null) {
            $out.reachable = $true
            try { $out.statusCode = [int]$errResp.StatusCode } catch {}
            try { $out.finalUrl = $errResp.ResponseUri.AbsoluteUri } catch {}
            try { if ($errResp.Headers["cf-mitigated"] -match 'challenge') { $out.cfChallenge = $true } } catch {}
            try {
                $sr = New-Object System.IO.StreamReader($errResp.GetResponseStream(), [System.Text.Encoding]::UTF8)
                $buf = New-Object char[] 8192
                $read = $sr.Read($buf, 0, $buf.Length)
                if ($read -gt 0) { $out.body = New-Object string($buf, 0, $read) }
                $sr.Close()
            } catch {}
            try { $errResp.Close() } catch {}
        } else {
            $out.err = $_.Exception.Message
        }
    } catch {
        $out.err = $_.Exception.Message
    } finally {
        if ($resp) { try { $resp.Close() } catch {} }
    }
    if ($out.body -match 'Just a moment|Attention Required!|cf-challenge|challenge-platform') {
        $out.cfChallenge = $true
    }
    return $out
}

function Get-RealNetInfo {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $p = Invoke-HttpProbe -Url "http://ip-api.com/json/?fields=status,country,countryCode,city,query" -TimeoutMs 4500
    $sw.Stop()
    if ($p.reachable -and $p.statusCode -eq 200 -and $p.body) {
        try {
            $j = $p.body | ConvertFrom-Json
            if ($j.status -eq "success") {
                return @{
                    ok = $true; pingMs = [int]$sw.ElapsedMilliseconds
                    ip = [string]$j.query; country = [string]$j.country
                    countryCode = [string]$j.countryCode; city = [string]$j.city
                }
            }
        } catch {}
    }
    $sw.Restart()
    $p2 = Invoke-HttpProbe -Url "https://api.ipify.org?format=text" -TimeoutMs 4500
    $sw.Stop()
    if ($p2.reachable -and $p2.statusCode -eq 200) {
        return @{ ok = $true; pingMs = [int]$sw.ElapsedMilliseconds; ip = $p2.body.Trim(); country = ""; countryCode = ""; city = "" }
    }
    $sw.Restart()
    $p3 = Invoke-HttpProbe -Url "http://connectivitycheck.gstatic.com/generate_204" -TimeoutMs 4000
    $sw.Stop()
    if ($p3.reachable -and ($p3.statusCode -eq 204 -or $p3.statusCode -eq 200)) {
        return @{ ok = $true; pingMs = [int]$sw.ElapsedMilliseconds; ip = ""; country = ""; countryCode = ""; city = "" }
    }
    return @{ ok = $false; pingMs = 0; ip = ""; country = ""; countryCode = ""; city = "" }
}

function Test-DownloadSpeed {
    param(
        [int]$MaxBytes = 1048576,
        [int]$MaxSec = 6,
        [int]$ReadTimeoutMs = 3500
    )
    $urls = @(
        "https://speed.cloudflare.com/__down?bytes=$MaxBytes",
        "https://proof.ovh.net/files/1Mb.dat",
        "https://cachefly.cachefly.net/1mb.test"
    )
    $lastErr = "Speed test failed"
    foreach ($u in $urls) {
        $req = $null
        $resp = $null
        $stream = $null
        $totalBytes = 0
        $aborted = $false
        try {
            $req = [System.Net.HttpWebRequest]::Create($u)
            $req.Method = "GET"
            $req.Timeout = 4500
            $req.ReadWriteTimeout = $ReadTimeoutMs
            $req.KeepAlive = $false
            $req.ServicePoint.ConnectionLeaseTimeout = 0
            $req.AllowAutoRedirect = $true
            $req.UserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
            $req.Headers.Add("Cache-Control", "no-cache")

            $ttfbSw = [System.Diagnostics.Stopwatch]::StartNew()
            $resp = $req.GetResponse()
            $ttfbSw.Stop()

            $stream = $resp.GetResponseStream()
            $stream.ReadTimeout = $ReadTimeoutMs
            $buf = New-Object byte[] 32768
            $dlSw = [System.Diagnostics.Stopwatch]::StartNew()
            while ($totalBytes -lt $MaxBytes) {
                $r = $stream.Read($buf, 0, $buf.Length)
                if ($r -le 0) { break }
                $totalBytes += $r
                if ($dlSw.ElapsedMilliseconds -ge ($MaxSec * 1000)) {
                    $aborted = $true
                    break
                }
            }
            $dlSw.Stop()

            if ($totalBytes -ge 65536) {
                $sec = [Math]::Max(0.15, $dlSw.Elapsed.TotalSeconds)
                $mbps = [Math]::Round(($totalBytes * 8.0) / ($sec * 1000000.0), 2)
                return @{
                    ok         = $true
                    stalled    = $false
                    mbps       = $mbps
                    bytes      = $totalBytes
                    ttfbMs     = [int]$ttfbSw.ElapsedMilliseconds
                    durationMs = [int]$dlSw.ElapsedMilliseconds
                    err        = ""
                }
            } else {
                $lastErr = "Too little data ($totalBytes B)"
            }
        } catch {
            $lastErr = $_.Exception.Message
        } finally {
            if ($aborted -and $req) { try { $req.Abort() } catch {} }
            if ($stream) { try { $stream.Close() } catch {} }
            if ($resp) { try { $resp.Close() } catch {} }
        }
    }
    return @{ ok = $false; stalled = $true; mbps = 0.0; bytes = 0; ttfbMs = 0; durationMs = 0; err = $lastErr }
}

function Test-TunnelStability {
    param([int]$WaitMs = 2000)
    Start-Sleep -Milliseconds $WaitMs
    $st = Get-WsStatus
    if (-not $st.connected) {
        return @{ stable = $false; status = $st; reason = "VPN disconnected after initial check" }
    }
    $p1 = Invoke-HttpProbe -Url "http://connectivitycheck.gstatic.com/generate_204" -TimeoutMs 4000
    if ($p1.reachable -and ($p1.statusCode -eq 204 -or $p1.statusCode -eq 200)) {
        return @{ stable = $true; status = $st; reason = "Verified" }
    }
    $p2 = Invoke-HttpProbe -Url "https://api.ipify.org?format=text" -TimeoutMs 4000
    if ($p2.reachable -and $p2.statusCode -eq 200) {
        return @{ stable = $true; status = $st; reason = "Verified" }
    }
    return @{ stable = $false; status = $st; reason = "Tunnel stalled after 2s hold" }
}

function Test-TargetSites {
    param([string[]]$SiteIds, [string]$CustomUrl = "", [string]$CountryCode = "")
    $res = @{}
    $cc = ($CountryCode + "").ToUpper()

    foreach ($id in $SiteIds) {
        switch ($id) {
            "polymarket" {
                $g = Invoke-HttpProbe -Url "https://polymarket.com/api/geoblock" -TimeoutMs 5500
                $done = $false
                if ($g.reachable -and $g.statusCode -eq 200 -and $g.body -match 'blocked') {
                    try {
                        $j = $g.body | ConvertFrom-Json
                        $cLabel = if ($j.country) { $j.country } else { $cc }
                        if ($j.blocked -eq $false) {
                            $res["polymarket"] = @{ status = "ok"; detail = "Allowed ($cLabel)" }
                        } else {
                            $res["polymarket"] = @{ status = "blocked"; detail = "Geo-blocked ($cLabel)" }
                        }
                        $done = $true
                    } catch {}
                }
                if (-not $done) {
                    $m = Invoke-HttpProbe -Url "https://polymarket.com" -TimeoutMs 5500
                    if (-not $m.reachable) { $res["polymarket"] = @{ status = "blocked"; detail = "No response" } }
                    elseif ($m.statusCode -eq 451 -or $m.body -match 'geoblock|not available in your') { $res["polymarket"] = @{ status = "blocked"; detail = "Geo-blocked" } }
                    elseif ($m.cfChallenge) { $res["polymarket"] = @{ status = "warn"; detail = "Cloudflare challenge ($cc)" } }
                    elseif ($m.statusCode -ge 200 -and $m.statusCode -lt 400) { $res["polymarket"] = @{ status = "ok"; detail = "HTTP $($m.statusCode) ($cc)" } }
                    else { $res["polymarket"] = @{ status = "blocked"; detail = "HTTP $($m.statusCode)" } }
                }
            }
            "bcgame" {
                $m = Invoke-HttpProbe -Url "https://bc.game" -TimeoutMs 5500
                $bcRestricted = @("US","GB","FR","NL","CW","AU","CN","KP","IR")
                if (-not $m.reachable) {
                    $res["bcgame"] = @{ status = "blocked"; detail = "No response" }
                } elseif ($m.statusCode -eq 451 -or $m.finalUrl -match 'restricted|blocked|geo' -or $m.body -match 'country is not supported|not available in your region|restricted jurisdiction|access restricted') {
                    $res["bcgame"] = @{ status = "blocked"; detail = "Geo-blocked ($cc)" }
                } elseif ($m.cfChallenge) {
                    if ($cc -and ($bcRestricted -contains $cc)) {
                        $res["bcgame"] = @{ status = "blocked"; detail = "Restricted country ($cc)" }
                    } else {
                        $res["bcgame"] = @{ status = "warn"; detail = "Cloudflare challenge ($cc)" }
                    }
                } elseif ($m.statusCode -ge 200 -and $m.statusCode -lt 400) {
                    if ($cc -and ($bcRestricted -contains $cc)) {
                        $res["bcgame"] = @{ status = "warn"; detail = "Loaded, but $cc is usually restricted" }
                    } else {
                        $res["bcgame"] = @{ status = "ok"; detail = "Available ($cc)" }
                    }
                } else {
                    $res["bcgame"] = @{ status = "blocked"; detail = "HTTP $($m.statusCode)" }
                }
            }
            "claude" {
                $m = Invoke-HttpProbe -Url "https://claude.ai/login" -TimeoutMs 5500
                if (-not $m.reachable) {
                    $res["claude"] = @{ status = "blocked"; detail = "No response" }
                } elseif ($m.finalUrl -match 'unavailable|unsupported|not-available' -or $m.body -match 'app_unavailable|not available in your country|currently unavailable in') {
                    $res["claude"] = @{ status = "blocked"; detail = "Unsupported region ($cc)" }
                } elseif ($m.cfChallenge) {
                    $res["claude"] = @{ status = "warn"; detail = "Cloudflare challenge (verify in browser)" }
                } elseif ($m.statusCode -eq 403 -or $m.statusCode -eq 451) {
                    $res["claude"] = @{ status = "blocked"; detail = "Blocked / IP banned (HTTP $($m.statusCode))" }
                } elseif ($m.statusCode -ge 200 -and $m.statusCode -lt 400) {
                    $res["claude"] = @{ status = "ok"; detail = "Available ($cc)" }
                } else {
                    $res["claude"] = @{ status = "blocked"; detail = "HTTP $($m.statusCode)" }
                }
            }
            "gemini" {
                $m = Invoke-HttpProbe -Url "https://gemini.google.com/app" -TimeoutMs 5500
                if (-not $m.reachable) {
                    $res["gemini"] = @{ status = "blocked"; detail = "No response" }
                } elseif ($m.finalUrl -match '/faq|sorry/index|unsupported' -or $m.body -match "isn't supported in your country|not available in your country|unusual traffic") {
                    $res["gemini"] = @{ status = "blocked"; detail = "Unavailable or IP flagged ($cc)" }
                } elseif ($m.statusCode -eq 403 -or $m.statusCode -eq 451 -or $m.statusCode -eq 429) {
                    $res["gemini"] = @{ status = "blocked"; detail = "Blocked (HTTP $($m.statusCode))" }
                } elseif ($m.statusCode -ge 200 -and $m.statusCode -lt 400) {
                    $res["gemini"] = @{ status = "ok"; detail = "Available ($cc)" }
                } else {
                    $res["gemini"] = @{ status = "blocked"; detail = "HTTP $($m.statusCode)" }
                }
            }
        }
    }

    if ($CustomUrl -and $CustomUrl.Trim()) {
        $u = $CustomUrl.Trim()
        if ($u -notmatch '^https?://') { $u = "https://$u" }
        $m = Invoke-HttpProbe -Url $u -TimeoutMs 5500
        if (-not $m.reachable) { $res["custom"] = @{ status = "blocked"; detail = "No response" } }
        elseif ($m.cfChallenge) { $res["custom"] = @{ status = "warn"; detail = "Cloudflare challenge" } }
        elseif ($m.statusCode -ge 200 -and $m.statusCode -lt 400) { $res["custom"] = @{ status = "ok"; detail = "HTTP $($m.statusCode)" } }
        else { $res["custom"] = @{ status = "blocked"; detail = "HTTP $($m.statusCode)" } }
    }
    return $res
}

function Load-Winners {
    if (-not (Test-Path $script:WinnersFile)) { return @() }
    try {
        $raw = [System.IO.File]::ReadAllText($script:WinnersFile, [System.Text.Encoding]::UTF8)
        if (-not $raw.Trim()) { return @() }
        $data = $raw | ConvertFrom-Json
        $arr = if ($data -is [System.Array]) { $data } else { @($data) }
        return @($arr | Sort-Object @{ Expression = { if ($_.speedMbps) { [double]$_.speedMbps } else { 0.0 } }; Descending = $true }, @{ Expression = { if ($_.pingMs) { [int]$_.pingMs } else { 99999 } }; Ascending = $true })
    } catch { return @() }
}

function Save-Winner($entry) {
    $list = New-Object System.Collections.Generic.List[object]
    $key = "$($entry.location)|$($entry.protocol)|$($entry.port)".ToLower()
    $list.Add($entry)
    foreach ($old in (Load-Winners)) {
        $ok = "$($old.location)|$($old.protocol)|$($old.port)".ToLower()
        if ($ok -ne $key -and $list.Count -lt 40) { $list.Add($old) }
    }
    $sorted = @($list | Sort-Object @{ Expression = { if ($_.speedMbps) { [double]$_.speedMbps } else { 0.0 } }; Descending = $true }, @{ Expression = { if ($_.pingMs) { [int]$_.pingMs } else { 99999 } }; Ascending = $true })
    $json = ConvertTo-Json -InputObject $sorted -Depth 8
    [System.IO.File]::WriteAllText($script:WinnersFile, $json, [System.Text.Encoding]::UTF8)
}
