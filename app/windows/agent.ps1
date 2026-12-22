# Patchwarden agent for Windows. Runs as SYSTEM (scheduled task "Patchwarden Agent", started at boot).
#
# It calls the Patchwarden server (HTTPS, long poll), takes jobs signed with the server's ECDSA P-256 key and does them
# here through the Windows Update API. It only knows the verbs in $Verbs: a stolen token gives nobody control over this
# computer, and a job counts only when it is signed, meant for this host, not expired and newer than the last one.
# Works with Windows PowerShell 5.1 (.NET Framework 4.7 or newer), nothing to install.
$ErrorActionPreference = "Stop"
$Version = "w1"
$Dir = Join-Path $env:ProgramData "Patchwarden"
$Conf = Get-Content (Join-Path $Dir "agent.json") -Raw | ConvertFrom-Json
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$script:Current = $null
# services that come and go on their own, and per-user services (suffix _1a2b3) that only run while somebody is logged in
$Transient = '^(sppsvc|edgeupdate|edgeupdatem|gupdate|gupdatem|MapsBroker|RemoteRegistry|TrustedInstaller|wuauserv|BITS|' +
             'UsoSvc|WaaSMedicSvc|DoSvc|InstallService|TokenBroker|msiserver|WinDefend|Sense|MpDefenderCoreService|' +
             'sysmain|wlidsvc|ClipSVC|AppXSvc|StateRepository|camsvc|lfsvc|NgcCtnrSvc|DsmSvc|DeviceInstall|' +
             'tiledatamodelsvc|WpnService|webthreatdefsvc|webthreatdefusersvc|MicrosoftEdgeElevationService)$|_[0-9a-f]{4,}$'

function With($h, $add) {
    # a copy of $h with the keys of $add set (+ on two hashtables fails when a key is in both)
    $n = @{}
    foreach ($k in $h.Keys) { $n[$k] = $h[$k] }
    foreach ($k in $add.Keys) { $n[$k] = $add[$k] }
    return $n
}

function Log([string]$m) {
    $f = Join-Path $Dir "agent.log"
    if ((Test-Path $f) -and (Get-Item $f).Length -gt 2MB) { Move-Item $f "$f.1" -Force }
    Add-Content -Path $f -Value ("{0} {1}" -f (Get-Date -Format "yyyy-MM-dd HH:mm:ss"), $m) -Encoding UTF8
}

function Send([string]$path, [byte[]]$data, [string]$type, [int]$timeout = 60) {
    $r = [Net.HttpWebRequest]::Create($Conf.server + $path)
    $r.Method = "POST"
    $r.AllowAutoRedirect = $false           # the token goes to the configured server only
    $r.Timeout = $timeout * 1000
    $r.ReadWriteTimeout = $timeout * 1000
    $r.ContentType = $type
    $r.UserAgent = "patchwarden-agent/$Version"
    $r.Headers.Add("Authorization", "Bearer " + $Conf.token)
    $r.Headers.Add("X-Patchwarden", "1")
    $r.ContentLength = $data.Length
    $s = $r.GetRequestStream(); $s.Write($data, 0, $data.Length); $s.Close()
    $resp = $r.GetResponse()
    try {
        $code = [int]$resp.StatusCode
        if ($code -ge 300) { throw "HTTP $code" }
        $text = (New-Object IO.StreamReader($resp.GetResponseStream(), [Text.Encoding]::UTF8)).ReadToEnd()
    } finally { $resp.Close() }
    if (-not $text) { return @{} }
    return $text | ConvertFrom-Json
}

function Post([string]$path, $body, [int]$timeout = 60) {
    $json = ConvertTo-Json -InputObject $body -Depth 10 -Compress
    return Send $path ([Text.Encoding]::UTF8.GetBytes($json)) "application/json" $timeout
}

function Say([string]$text) {
    if (-not $script:Current) { return }
    try { [void](Post "/api/agent/step" @{ id = $script:Current; text = $text } 20) } catch { Log "step: $_" }
}

function HttpCode($err) {
    try { return [int]$err.Exception.InnerException.Response.StatusCode } catch { }
    try { return [int]$err.Exception.Response.StatusCode } catch { return 0 }
}

function Deliver([string]$jid, $res) {
    $json = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $res -Depth 10 -Compress))
    $ms = New-Object IO.MemoryStream
    $gz = New-Object IO.Compression.GZipStream($ms, [IO.Compression.CompressionMode]::Compress)
    $gz.Write($json, 0, $json.Length); $gz.Close()
    $blob = $ms.ToArray()
    foreach ($wait in 2, 5, 15, 30, 60, 120, 300, 600, 0) {
        try { [void](Send "/api/agent/result/$jid" $blob "application/octet-stream" 300); return }
        catch {
            $c = HttpCode $_
            if ($c -in 401, 404, 410, 413) { Log "result refused: $c"; return }   # nobody waits for it any more
            Log "result: $_"
        }
        Start-Sleep -Seconds $wait
    }
}

# ---------------------------------------------------------------- the signed order

function Check($job) {
    $raw = [Convert]::FromBase64String([string]$job.job)
    $sig = [Convert]::FromBase64String([string]$job.sig)
    $k = [Convert]::FromBase64String([string]$Conf.key)
    if ($k.Length -ne 64 -or $sig.Length -ne 64) { throw "bad key or signature" }
    $q = New-Object Security.Cryptography.ECPoint
    $q.X = [byte[]]$k[0..31]; $q.Y = [byte[]]$k[32..63]
    $p = New-Object Security.Cryptography.ECParameters
    $p.Curve = [Security.Cryptography.ECCurve+NamedCurves]::nistP256
    $p.Q = $q
    $ec = [Security.Cryptography.ECDsa]::Create($p)
    if (-not $ec.VerifyData($raw, $sig, [Security.Cryptography.HashAlgorithmName]::SHA256)) { throw "bad signature" }
    $d = [Text.Encoding]::UTF8.GetString($raw) | ConvertFrom-Json
    $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    if ($d.agent -ne $Conf.name -or [double]$d.exp -lt $now -or $d.id -notmatch '^[0-9a-f]{16}$') {
        throw "order is not for this host, or too old"
    }
    $seqFile = Join-Path $Dir "seq.txt"
    $last = if (Test-Path $seqFile) { [decimal](Get-Content $seqFile -Raw) } else { [decimal]0 }
    if ([decimal]$d.seq -le $last) { throw "order was here before" }
    Set-Content -Path $seqFile -Value ([decimal]$d.seq).ToString() -Encoding ASCII
    if (-not $Verbs.ContainsKey([string]$d.verb)) { throw "unknown verb" }
    return $d
}

function Refuse($job, $why) {
    try { $jid = ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([string]$job.job)) | ConvertFrom-Json).id } catch { return }
    if ($jid -match '^[0-9a-f]{16}$') { Deliver $jid @{ ok = $false; error = ("order refused: $why").Substring(0, [Math]::Min(200, "order refused: $why".Length)) } }
}

# ---------------------------------------------------------------- Windows Update

function Session { $s = New-Object -ComObject Microsoft.Update.Session; $s.ClientApplicationID = "Patchwarden"; return $s }

function Pending {
    # what Windows Update itself offers, without virus definitions (Windows installs those several times a day)
    $r = (Session).CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
    $out = @()
    foreach ($u in $r.Updates) {
        $cats = @($u.Categories | ForEach-Object { $_.Name })
        if ($cats -contains "Definition Updates") { continue }
        $out += $u
    }
    return $out
}

function RebootPending {
    return (Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired") -or
           (Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending")
}

function OsInfo {
    $os = Get-CimInstance Win32_OperatingSystem
    $cv = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion"
    return @{ caption = [string]$os.Caption; version = "{0}.{1}" -f $os.BuildNumber, $cv.UBR; display = [string]$cv.DisplayVersion
              boot = $os.LastBootUpTime.ToUniversalTime().ToString("o") }
}

function Services {
    return @(Get-Service | Where-Object { $_.Status -eq "Running" -and $_.StartType -eq "Automatic" -and $_.Name -notmatch $Transient } |
             ForEach-Object { $_.Name })
}

function Lost($before) {
    $now = Services
    return @($before | Where-Object { $now -notcontains $_ })
}

function Settle($before, [int]$seconds) {
    $end = (Get-Date).AddSeconds($seconds)
    do {
        $lost = Lost $before
        if (-not $lost) { return @() }
        Start-Sleep -Seconds 15
    } while ((Get-Date) -lt $end)
    return $lost
}

function Restart-Now($jid, $res, $before) {
    $info = @{ job = $jid; res = $res; before = $before; boot = (OsInfo).boot }
    Set-Content -Path (Join-Path $Dir "reboot.json") -Value (ConvertTo-Json $info -Depth 10 -Compress) -Encoding UTF8
    Say "Neistart"
    Log "restarting"
    & shutdown.exe /r /t 20 /c "Patchwarden: restart after updates" /d p:2:17 | Out-Null
    Start-Sleep -Seconds 1800   # Windows takes this process down with it
    Remove-Item (Join-Path $Dir "reboot.json") -ErrorAction SilentlyContinue
    return (With $res @{ result = "broken"; error = "Neistart ass net geschitt"; why = "Updates installéiert, Neistart mat der Hand" })
}

function Finish-Reboot {
    $f = Join-Path $Dir "reboot.json"
    if (-not (Test-Path $f)) { return }
    $p = Get-Content $f -Raw | ConvertFrom-Json
    $script:Current = [string]$p.job
    $res = @{}
    $p.res.PSObject.Properties | ForEach-Object { $res[$_.Name] = $_.Value }
    if ((OsInfo).boot -eq $p.boot) {
        $res = With $res @{ result = "broken"; error = "Neistart ass net geschitt" }
    } else {
        Say "Gesondheets-Check"
        $lost = Settle @($p.before) 600
        if ($lost) {
            $res = With $res @{ result = "broken"; error = "Servicer net méi um Lafen: " + ($lost[0..7] -join ", ") }
        } else {
            $why = (@([string]$res["why"], "nei gestart", "Servicer ok") | Where-Object { $_ }) -join ", "
            $res = With $res @{ result = "done"; why = $why }
        }
    }
    Remove-Item $f -ErrorAction SilentlyContinue
    Deliver $script:Current @{ ok = $true; result = $res }
    $script:Current = $null
}

function V-Collect($a) {
    $ups = @(foreach ($u in Pending) {
        $cats = @($u.Categories | ForEach-Object { $_.Name })
        @{ id = [string]$u.Identity.UpdateID; kb = [string](@($u.KBArticleIDs) | Select-Object -First 1); title = [string]$u.Title
           severity = [string]$u.MsrcSeverity; security = [bool]($cats -contains "Security Updates")
           size = [long]$u.MaxDownloadSize; downloaded = [bool]$u.IsDownloaded
           reboot = [bool]($u.InstallationBehavior.RebootBehavior -ne 0) }
    })
    $c = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='C:'"
    return (With (OsInfo) @{ updates = $ups; reboot_pending = [bool](RebootPending); free_gb = [math]::Floor($c.FreeSpace / 1GB) })
}

function Selected($a) {
    # exactly the updates the item offered that Windows still offers
    $want = @(([string]$a.offer).Split(",") | Where-Object { $_ -match '^[0-9a-fA-F-]{36}$' })
    if (-not $want) { throw "keng Updates am Optrag" }
    $col = New-Object -ComObject Microsoft.Update.UpdateColl
    foreach ($u in Pending) {
        if ($want -contains [string]$u.Identity.UpdateID) {
            if (-not $u.EulaAccepted) { $u.AcceptEula() }
            [void]$col.Add($u)
        }
    }
    return , $col
}

function V-Download($a) {
    $col = Selected $a
    if ($col.Count -eq 0) { return @{ downloaded = 0 } }
    $d = (Session).CreateUpdateDownloader()
    $d.Updates = $col
    $r = $d.Download()
    if ($r.ResultCode -notin 2, 3) { throw "Download: ResultCode $($r.ResultCode)" }
    return @{ downloaded = $col.Count }
}

function V-Update($a) {
    $res = @{ mode = "windows" }
    $before = Services
    if ($a.action -eq "reboot") {
        if (-not (RebootPending)) { return (With $res @{ mode = "none"; result = "done"; why = "Neistart net méi néideg" }) }
        return (Restart-Now $script:Current $res $before)
    }
    $col = Selected $a
    if ($col.Count -eq 0) { return (With $res @{ result = "done"; why = "Windows bitt dës Updates net méi un" }) }
    Say "Backup"
    $w = $null
    try {
        Checkpoint-Computer -Description "Patchwarden before updates" -RestorePointType MODIFY_SETTINGS -WarningVariable w -WarningAction SilentlyContinue
        $res["backup"] = if ($w) { "keen Wiederherstellungspunkt ($($w[0]))" } else { "Wiederherstellungspunkt" }
    } catch { $res["backup"] = "keen Wiederherstellungspunkt ($($_.Exception.Message))" }
    Say "Eroflueden"
    $d = (Session).CreateUpdateDownloader()
    $d.Updates = $col
    $dr = $d.Download()
    if ($dr.ResultCode -notin 2, 3) { return (With $res @{ result = "failed"; why = "Download: ResultCode $($dr.ResultCode)" }) }
    Say "Update"
    $i = (Session).CreateUpdateInstaller()
    $i.Updates = $col
    $ir = $i.Install()
    $ok = 0
    $bad = @()
    for ($n = 0; $n -lt $col.Count; $n++) {
        $c = $ir.GetUpdateResult($n).ResultCode
        if ($c -in 2, 3) { $ok++ } else { $bad += $col.Item($n).Title }
    }
    $res["why"] = "$ok Updates"
    if ($ok -eq 0) { return (With $res @{ result = "unchanged"; why = "näischt installéiert"; error = ($bad -join "; ") }) }
    if ($bad) { $res["error"] = "net installéiert: " + ($bad -join "; ") }
    if ($ir.RebootRequired -or (RebootPending)) {
        if ($a.stage -eq "install") { $res["why"] += ", Neistart ausstoend" }
        else { return (Restart-Now $script:Current $res $before) }
    }
    Say "Gesondheets-Check"
    $lost = Settle $before 180
    if ($lost) { return (With $res @{ result = "broken"; error = "Servicer net méi um Lafen: " + ($lost[0..7] -join ", ") }) }
    $res["result"] = if ($bad) { "broken" } else { "done" }
    return $res
}

$Verbs = @{ collect = ${function:V-Collect}; download = ${function:V-Download}; update = ${function:V-Update}
            dry = { param($a) @{ result = "dry-run"; mode = "windows" } } }

function Work($d) {
    $script:Current = [string]$d.id
    # a long download or install is no silence: a second runspace says so every 30 s
    $beat = [powershell]::Create()
    [void]$beat.AddScript({
        param($server, $token, $jid, $ver)
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        while ($true) {
            Start-Sleep -Seconds 30
            try {
                $r = [Net.HttpWebRequest]::Create("$server/api/agent/step"); $r.Method = "POST"; $r.AllowAutoRedirect = $false
                $r.ContentType = "application/json"; $r.UserAgent = "patchwarden-agent/$ver"; $r.Timeout = 20000
                $r.Headers.Add("Authorization", "Bearer $token"); $r.Headers.Add("X-Patchwarden", "1")
                $b = [Text.Encoding]::UTF8.GetBytes("{""id"":""$jid"",""text"":""""}")
                $s = $r.GetRequestStream(); $s.Write($b, 0, $b.Length); $s.Close(); $r.GetResponse().Close()
            } catch { }
        }
    }).AddArgument($Conf.server).AddArgument($Conf.token).AddArgument($script:Current).AddArgument($Version)
    $h = $beat.BeginInvoke()
    try {
        Log ("job: {0} {1}" -f $d.verb, $d.args.name)
        $res = @{ ok = $true; result = (& $Verbs[[string]$d.verb] $d.args) }
    } catch {
        Log ("job failed: {0}" -f $_)
        $res = @{ ok = $false; error = ([string]$_).Substring(0, [Math]::Min(300, ([string]$_).Length)) }
    } finally {
        $beat.Stop(); $beat.Dispose()
    }
    $jid = $script:Current
    $script:Current = $null
    Deliver $jid $res
}

# ---------------------------------------------------------------- main loop

Log "agent $($Conf.name) -> $($Conf.server)"
try { Finish-Reboot } catch { Log "after restart: $_" }
$wait = 5
while ($true) {
    try {
        $job = Post "/api/agent/poll" @{ version = $Version } 60
        $wait = 5
        if ($job.job) {
            try { $d = Check $job } catch { Log "order refused: $_"; Refuse $job $_; continue }
            Work $d
        }
    } catch {
        Log "no connection: $_"
        Start-Sleep -Seconds $wait
        $wait = [Math]::Min($wait * 2, 120)
    }
}
