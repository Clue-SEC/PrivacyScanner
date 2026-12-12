<#
.SYNOPSIS
  Privacy & connection scanner for Windows.

.DESCRIPTION
  Read-only. Watches network activity for a while and reports:
    1. Which apps / services send data to the INTERNET (and to which hosts)
    2. Which of those hosts look like telemetry / analytics / tracking
    3. Who is CONNECTED INTO this PC right now (inbound connections)
    4. Which apps are LISTENING for connections from the network
    5. Remote-access tools installed or running (TeamViewer, AnyDesk, ...)
    6. Windows remote-access & telemetry settings (RDP, WinRM, SSH, shares,
       firewall, diagnostic data level, advertising ID)

  It changes no Windows settings. Needs NetTrace.cs and tracker-domains.txt next to it.

  Run as Administrator, it records a kernel network trace for the scan window, so it
  sees every TCP connection however short, outbound UDP (QUIC / HTTP3), every accepted
  inbound connection, bytes sent and which app looked up which host name.
  The temporary trace file is deleted afterwards.
  Without Administrator it checks the TCP table about 10 times a second instead:
  very short connections can still slip through and UDP traffic is not visible.
  Newer Windows builds also hide the DNS cache, so most host names stay unknown.

.PARAMETER BlocklistPath
  Optional extra tracker list on disk (hosts-file, plain-domain or ||domain^ format).

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\Scan-Connections.ps1
  powershell -ExecutionPolicy Bypass -File .\Scan-Connections.ps1 -DurationSeconds 120

  Run from an *Administrator* PowerShell for complete results (otherwise the
  paths of some system processes cannot be read).
#>
[CmdletBinding()]
param(
    [int]$DurationSeconds = 30,
    [int]$IntervalSeconds = 3,
    [string]$OutputDir = '',
    [string]$BlocklistPath = '',
    [switch]$NoTrace
)

$ErrorActionPreference = 'SilentlyContinue'
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $OutputDir) { $OutputDir = Join-Path $scriptDir 'reports' }
try {
    Add-Type -Path (Join-Path $scriptDir 'NetTrace.cs') -ReferencedAssemblies 'System.Core', 'System.Xml' -ErrorAction Stop
} catch {
    Write-Host "Cannot load NetTrace.cs (it must be next to this script): $_" -ForegroundColor Red
    exit 1
}
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)

# ---------------------------------------------------------------- helpers
function Test-LocalAddress([string]$ip) {
    if ($ip -match '^::ffff:') { $ip = $ip -replace '^::ffff:', '' }
    if ($ip -match '^(127\.|0\.0\.0\.0$)' -or $ip -eq '::1' -or $ip -eq '::') { return 'Loopback' }
    if ([PsNet.Addr]::IsGroup($ip)) { return 'LAN' }            # multicast / broadcast
    if ($ip -match '^(10\.|192\.168\.|169\.254\.)' -or
        $ip -match '^172\.(1[6-9]|2\d|3[01])\.' -or
        $ip -match '^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.' -or   # CGNAT / Tailscale-style VPN
        $ip -match '^(fe80|fc|fd)') { return 'LAN' }
    return 'Internet'
}

# Tracker detection uses several signals, each with a confidence level:
#   High   - the looked-up name, or any alias (CNAME) behind it, is on a tracker list
#   Medium - listed, but the evidence is indirect; or a whole word in the name suggests tracking
#   Low    - no name evidence, but the app sends small amounts at very regular intervals
$trackerExact = @{}      # domain -> category
$trackerWild  = @()
$notTracker   = @{}
foreach ($line in (Get-Content (Join-Path $scriptDir 'tracker-domains.txt'))) {
    $line = ($line -replace '#.*$', '').Trim().ToLower()
    if (-not $line) { continue }
    if ($line.StartsWith('!')) { $notTracker[$line.Substring(1).Trim()] = $true; continue }
    $d, $cat = $line -split '\s+', 2
    if (-not $cat) { $cat = 'tracker' }
    if ($d.Contains('*')) { $trackerWild += [pscustomobject]@{ Pattern = $d; Category = $cat } } else { $trackerExact[$d] = $cat }
}
if ($trackerExact.Count -eq 0) { Write-Host 'Warning: tracker-domains.txt is missing or empty - only name guesses will be used.' -ForegroundColor Yellow }
if ($BlocklistPath) {
    if (Test-Path -LiteralPath $BlocklistPath) {
        foreach ($line in [IO.File]::ReadLines((Resolve-Path -LiteralPath $BlocklistPath).ProviderPath)) {
            if ($line -match '^\s*(?:(?:0\.0\.0\.0|127\.0\.0\.1|::1?)\s+|\|\|)?([a-z0-9_-]+(?:\.[a-z0-9_-]+)+)\^?\s*(?:#.*)?$') {
                $d = $Matches[1].ToLower()
                if ($d -notmatch '^[\d.]+$' -and -not $trackerExact.ContainsKey($d)) { $trackerExact[$d] = 'on your blocklist' }
            }
        }
    } else { Write-Host "Warning: blocklist not found: $BlocklistPath" -ForegroundColor Yellow }
}

function Get-ParentDomains([string]$name) {
    $parts = $name.Split('.')
    for ($i = 0; $i -lt $parts.Count - 1; $i++) { $parts[$i..($parts.Count - 1)] -join '.' }
}
function Find-ListedTracker([string]$name) {
    foreach ($d in (Get-ParentDomains $name)) { if ($trackerExact.ContainsKey($d)) { return "$d ($($trackerExact[$d]))" } }
    foreach ($w in $trackerWild) { if ($name -like $w.Pattern -or $name -like "*.$($w.Pattern)") { return "$($w.Pattern) ($($w.Category))" } }
}
# Whole words only, so e.g. "adserver" matches but "statistics-course" or "pathtracker" do not.
$TrackerWords = '^(telemetry|analytics?|metrics?|tracking|tracker|beacons?|stats|pixel|adserver|adservice|ads|crashreport(s|ing)?|crashlytics)$'
function Find-TrackerWord([string]$name) {
    foreach ($d in (Get-ParentDomains $name)) { if ($notTracker.ContainsKey($d)) { return } }
    foreach ($w in ($name -split '[.\-_]')) { if ($w -match $TrackerWords) { return $w } }
}

# $info comes from Get-HostInfo. Returns Confidence ('' = nothing found) and Reason.
function Get-TrackerVerdict($info, $flow) {
    $listed = $null; $clean = 0
    foreach ($chain in $info.Chains) {
        $hit = $null
        foreach ($n in $chain.Split('|')) {
            $m = Find-ListedTracker $n
            if ($m) { $hit = if ($n -eq $chain.Split('|')[0]) { "Listed: $m" } else { "Alias of listed: $m" }; break }
        }
        if ($hit) { if (-not $listed) { $listed = $hit } } else { $clean++ }
    }
    if ($listed) {
        if ($info.Kind -eq 'rDNS') { return @{ Confidence = 'Medium'; Reason = "$listed, from reverse DNS" } }
        if ($clean) { return @{ Confidence = 'Medium'; Reason = "$listed, but the address is shared with other sites" } }
        return @{ Confidence = 'High'; Reason = $listed }
    }
    if ($info.Kind -eq 'DNS') {
        foreach ($chain in $info.Chains) {
            $w = Find-TrackerWord $chain.Split('|')[0]
            if ($w) { return @{ Confidence = 'Medium'; Reason = "Name contains '$w' (guess)" } }
        }
    }
    if ($flow.Direction -eq 'Outbound' -and $flow.Bursts.Count -ge 6 -and $flow.BytesSent -lt 200KB) {
        $gaps = for ($i = 1; $i -lt $flow.Bursts.Count; $i++) { ($flow.Bursts[$i] - $flow.Bursts[$i - 1]).TotalSeconds }
        $avg = ($gaps | Measure-Object -Average).Average
        $var = ($gaps | ForEach-Object { ($_ - $avg) * ($_ - $avg) } | Measure-Object -Average).Average
        if ($avg -ge 2 -and [Math]::Sqrt($var) / $avg -lt 0.15) {
            return @{ Confidence = 'Low'; Reason = ('Sends every {0:N0}s - may be tracking or just a keep-alive' -f $avg) }
        }
    }
    return @{ Confidence = ''; Reason = '' }
}

$RemoteToolPatterns = 'teamviewer|anydesk|rustdesk|screenconnect|connectwise|splashtop|logmein|' +
    'remoting_host|chrome remote desktop|vnc|ammyy|remotepc|supremo|ngrok|parsec|radmin|' +
    'zoho assist|dwservice|dwagent|gotomypc|bomgar|beyondtrust|atera|meshagent|meshcentral|' +
    'kaseya|ninjarmm|action1|simplehelp|netsupport|quickassist|remoteutilities|rutserv|' +
    'aeroadmin|getscreen|tightvnc|ultravnc|realvnc|tailscale|zerotier|hamachi|cloudflared'

$sigCache = @{}
function Get-Signer([string]$path) {
    if (-not $path) { return @{ Status = 'Unknown (no access)'; Signer = '' } }
    if ($sigCache.ContainsKey($path)) { return $sigCache[$path] }
    $s = Get-AuthenticodeSignature -FilePath $path
    $signer = ''
    if ($s.SignerCertificate) {
        $subj = $s.SignerCertificate.Subject
        if ($subj -match 'O="?([^",]+)') { $signer = $Matches[1] }
        elseif ($subj -match 'CN="?([^",]+)') { $signer = $Matches[1] }
    }
    $r = @{ Status = [string]$s.Status; Signer = $signer }
    $sigCache[$path] = $r
    return $r
}

function Get-PathFlag([string]$path) {
    if (-not $path) { return '' }
    $p = $path.ToLower()
    if ($p -match '\\(temp|downloads)\\') { return 'Runs from Temp/Downloads' }
    if ($p -match '\\appdata\\') { return 'Runs from AppData' }
    return ''
}

# ---------------------------------------------------------------- sampling
Write-Host ''
Write-Host '=== Privacy & Connection Scanner ===' -ForegroundColor Cyan
if (-not $isAdmin) {
    Write-Host 'Note: not running as Administrator - UDP/QUIC, most host names (so most trackers) and some very short connections will be missed.' -ForegroundColor Yellow
}
Write-Host "Watching network activity for $DurationSeconds seconds (use your PC normally)..." -ForegroundColor Cyan

$procInfo = @{}   # pid -> info
$dnsMap   = @{}   # ip     -> set of name chains "looked-up name|alias|..." (DNS cache and trace)
$dnsByPid = @{}   # pid|ip -> set of name chains looked up by that process (trace only)
$rdnsMap  = @{}   # ip     -> reverse DNS name

function Add-Chain($map, [string]$key, [string]$chain) {
    if (-not $map.ContainsKey($key)) { $map[$key] = @{} }
    $map[$key][$chain] = $true
}

function Update-ProcessTable {
    $svcByPid = @{}
    Get-CimInstance Win32_Service | Where-Object { $_.ProcessId -gt 0 } | ForEach-Object {
        if (-not $svcByPid.ContainsKey([int]$_.ProcessId)) { $svcByPid[[int]$_.ProcessId] = @() }
        $svcByPid[[int]$_.ProcessId] += $_.Name
    }
    Get-CimInstance Win32_Process | ForEach-Object {
        $id = [int]$_.ProcessId
        if (-not $procInfo.ContainsKey($id)) {
            $path = $_.ExecutablePath
            if (-not $path) { $path = [PsNet.TcpPoller]::ImagePath($id) }
            $procInfo[$id] = [pscustomobject]@{
                Pid      = $id
                Name     = $_.Name
                Path     = $path
                Services = ($svcByPid[$id] -join ', ')
            }
        }
    }
    $procInfo[4] = [pscustomobject]@{ Pid = 4; Name = 'System'; Path = ''; Services = 'Windows kernel' }
}

function Update-DnsMap {
    $cache = @(Get-DnsClientCache)
    $aliasOf = @{}   # alias target -> name pointing at it
    foreach ($r in $cache) { if ($r.Type -eq 5 -and $r.Data) { $aliasOf[([string]$r.Data).TrimEnd('.').ToLower()] = ([string]$r.Name).TrimEnd('.').ToLower() } }
    foreach ($r in $cache) {
        if ($r.Type -notin 1, 28 -or -not $r.Data) { continue }
        # Walk the aliases back from the CDN name to the name the app really asked for.
        $chain = @(([string]$r.Name).TrimEnd('.').ToLower())
        while ($aliasOf.ContainsKey($chain[0]) -and $chain -notcontains $aliasOf[$chain[0]]) { $chain = @($aliasOf[$chain[0]]) + $chain }
        $entry = ([string]$r.Entry).TrimEnd('.').ToLower()
        if ($entry -and $chain -notcontains $entry) { $chain = @($entry) + $chain }
        Add-Chain $dnsMap ([PsNet.Addr]::Text([Net.IPAddress]::Parse([string]$r.Data))) (($chain | Where-Object { $_ }) -join '|')
    }
}

function Get-HostInfo([int]$processId, [string]$ip) {
    $set = $dnsByPid["$processId|$ip"]
    if (-not $set) { $set = $dnsMap[$ip] }
    if ($set) {
        $chains = @($set.Keys | Sort-Object)
        $names = @($chains | ForEach-Object { $_.Split('|')[0] } | Sort-Object -Unique)
        $label = ($names | Select-Object -First 3) -join ' / '
        if ($names.Count -gt 3) { $label += " (+$($names.Count - 3) more)" }
        return @{ Kind = 'DNS'; Chains = $chains; Label = $label }
    }
    if ($rdnsMap.ContainsKey($ip)) { return @{ Kind = 'rDNS'; Chains = @($rdnsMap[$ip].ToLower()); Label = "$($rdnsMap[$ip]) (rDNS)" } }
    return @{ Kind = ''; Chains = @(); Label = '' }
}

# Kernel network trace: needs Administrator. Returns $true when recording.
$traceName = "PrivacyScanner-$PID"
$traceDir  = Join-Path ([IO.Path]::GetTempPath()) $traceName
$traceFile = Join-Path $traceDir 'net.etl'
$traceMaxMB = 256
function Start-NetTrace {
    New-Item -ItemType Directory -Force -Path $traceDir | Out-Null
    $providers = Join-Path $traceDir 'providers.txt'
    @('{7DD42A49-5329-4832-8DFD-43D979153A88} 0x30 5',     # Kernel-Network: IPv4 + IPv6
      '{1C95126E-7EEA-49A9-A3FE-A378B03DDB4D} 0xffffffffffffffff 5',     # DNS-Client
      '{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716} 0x10 5') |   # Kernel-Process: process start
        Set-Content -Path $providers -Encoding Ascii
    $out = & logman.exe start $traceName -pf $providers -o $traceFile -f bincirc -max $traceMaxMB -bs 256 -nb 32 128 -ets
    if ($LASTEXITCODE -eq 0) { return $true }
    Write-Host "Could not start the network trace, using TCP polling only: $($out -join ' ')" -ForegroundColor Yellow
    return $false
}

$ownIps = [string[]]@(Get-NetIPAddress | ForEach-Object { [PsNet.Addr]::Text([Net.IPAddress]::Parse(($_.IPAddress -replace '%.*$', ''))) })
$flows = @{}
$tracing = $false
$captureMode = 'TCP polling only (no UDP)'
$poller = New-Object PsNet.TcpPoller (, $ownIps)
try {
    if ($isAdmin -and -not $NoTrace) { $tracing = Start-NetTrace }
    $poller.Start(100)
    $end = (Get-Date).AddSeconds($DurationSeconds)
    $snap = 0
    do {
        $snap++
        Update-ProcessTable
        Update-DnsMap
        $left = [Math]::Max([int]($end - (Get-Date)).TotalSeconds, 0)
        Write-Host ("  check {0}: {1} TCP connections so far, {2}s left" -f $snap, $poller.Count, $left)
        if ($left -gt 0) { Start-Sleep -Seconds ([Math]::Min($IntervalSeconds, $left)) }
    } while ((Get-Date) -lt $end)
    $poller.Stop()
    if ($poller.Samples -eq 0) { Write-Host "Warning: could not read the TCP table: $($poller.Error)" -ForegroundColor Yellow }
    $listenTcp = @(Get-NetTCPConnection -State Listen)

    if ($tracing) {
        & logman.exe stop $traceName -ets | Out-Null
        $tracing = $false
        Write-Host 'Reading the network trace (can take a minute after heavy traffic)...' -ForegroundColor Cyan
        $ports = [int[]]@(@($poller.GetListeningPorts()) + @($listenTcp | ForEach-Object { [int]$_.LocalPort }) | Sort-Object -Unique)
        $reader = New-Object PsNet.TraceReader ($ownIps, $ports)
        try {
            $reader.Read($traceFile)
            foreach ($k in $reader.Flows.Keys) { $flows[$k] = $reader.Flows[$k] }
            foreach ($d in $reader.Dns) { Add-Chain $dnsMap $d[1] $d[2]; Add-Chain $dnsByPid "$($d[0])|$($d[1])" $d[2] }
            foreach ($id in $reader.Processes.Keys) {
                if (-not $procInfo.ContainsKey($id)) {   # started and exited between two checks
                    $img = $reader.Processes[$id]
                    $procInfo[$id] = [pscustomobject]@{ Pid = $id; Name = (Split-Path $img -Leaf); Path = $img; Services = '' }
                }
            }
            if ($reader.NetworkEvents -gt 0) { $captureMode = "Full trace, TCP + UDP ($($reader.NetworkEvents) network events)" }
            else { Write-Host 'Warning: the trace holds no network events - only TCP polling results are shown.' -ForegroundColor Yellow }
            if ((Get-Item $traceFile).Length -ge ($traceMaxMB - 2) * 1MB) {
                $captureMode += '; trace file filled up, so the earliest events were lost'
                Write-Host 'Warning: the trace filled up and the earliest events were lost. Use a shorter -DurationSeconds.' -ForegroundColor Yellow
            }
        } catch { Write-Host "Warning: could not read the trace, TCP polling results only: $_" -ForegroundColor Yellow }
    }
} finally {
    # Also runs on Ctrl+C: never leave a trace running or its file behind.
    $poller.Stop()
    if ($tracing) { & logman.exe stop $traceName -ets | Out-Null }
    if (Test-Path -LiteralPath $traceDir) { Remove-Item -LiteralPath $traceDir -Recurse -Force }
}

$images = $poller.GetImages()
foreach ($id in $images.Keys) {
    if (-not $procInfo.ContainsKey($id)) {
        $procInfo[$id] = [pscustomobject]@{ Pid = $id; Name = (Split-Path $images[$id] -Leaf); Path = $images[$id]; Services = '' }
    }
}

# Add what polling saw, unless the trace already has it.
$known = @{}
foreach ($f in @($flows.Values) + @($poller.GetFlows() | Where-Object { $_.Pid -ne 0 })) { $known["$($f.Protocol)|$($f.RemoteAddress)|$($f.RemotePort)"] = $true }
foreach ($f in $poller.GetFlows()) {
    if ($f.Pid -eq 0 -and $known.ContainsKey("TCP|$($f.RemoteAddress)|$($f.RemotePort)")) { continue }
    $k = [PsNet.Flow]::Key('TCP', $f.Pid, $f.RemoteAddress, $f.RemotePort, $f.LocalPort, $f.Direction)
    if ($flows.ContainsKey($k)) { $flows[$k].State = $f.State } else { $flows[$k] = $f }
}
$procInfo[0] = [pscustomobject]@{ Pid = 0; Name = '(closed - app unknown)'; Path = ''; Services = '' }

# ---------------------------------------------------------------- name resolution
Update-DnsMap
$need = $flows.Values | ForEach-Object { $_.RemoteAddress } | Sort-Object -Unique |
    Where-Object { -not $dnsMap.ContainsKey($_) -and -not [PsNet.Addr]::IsGroup($_) }
$tasks = @{}
foreach ($ip in $need) { $tasks[$ip] = [System.Net.Dns]::GetHostEntryAsync($ip) }
$deadline = (Get-Date).AddSeconds(4)
while ((Get-Date) -lt $deadline -and ($tasks.Values | Where-Object { -not $_.IsCompleted })) { Start-Sleep -Milliseconds 200 }
foreach ($ip in $tasks.Keys) {
    $t = $tasks[$ip]
    if ($t.IsCompleted -and -not $t.IsFaulted -and $t.Result.HostName -ne $ip) { $rdnsMap[$ip] = $t.Result.HostName }
}

# ---------------------------------------------------------------- build connection rows
$DiscoveryPorts = 67, 68, 137, 138, 546, 547, 1900, 3702, 5353, 5355
$rows = @(foreach ($c in $flows.Values) {
    $p = $procInfo[$c.Pid]
    $info = Get-HostInfo $c.Pid $c.RemoteAddress
    $scope = Test-LocalAddress $c.RemoteAddress
    $verdict = if ($scope -eq 'Internet') { Get-TrackerVerdict $info $c } else { @{ Confidence = ''; Reason = '' } }
    $note = ''
    if ($c.Protocol -eq 'UDP' -and $c.RemotePort -eq 443) { $note = 'QUIC / HTTP3' }
    elseif ($c.Protocol -eq 'UDP' -and $scope -eq 'LAN' -and ($c.LocalPort -in $DiscoveryPorts -or $c.RemotePort -in $DiscoveryPorts)) { $note = 'Network discovery (normal)' }
    elseif ($c.State -eq 'TimeWait' -and $c.Pid -eq 0) { $note = 'Closed just before or during the scan' }
    [pscustomobject]@{
        Direction   = $c.Direction
        Scope       = $scope
        Protocol    = $c.Protocol
        Process     = $(if ($p) { $p.Name } else { "PID $($c.Pid) (exited)" })
        Pid         = $c.Pid
        Services    = $(if ($p) { $p.Services } else { '' })
        RemoteHost  = $info.Label
        RemoteIP    = $c.RemoteAddress
        Port        = $c.RemotePort
        LocalPort   = $c.LocalPort
        Connections = $c.Connections
        SentKB      = $(if ($c.Source -eq 'Trace') { [Math]::Round($c.BytesSent / 1KB, 1) } else { '' })
        Tag         = $(if ($verdict.Confidence) { 'Telemetry/Analytics' } else { '' })
        Confidence  = $verdict.Confidence
        Reason      = $verdict.Reason
        Note        = $note
        Path        = $(if ($p) { $p.Path } else { '' })
        FirstSeen   = $c.FirstSeen.ToString('HH:mm:ss')
    }
})

# ---------------------------------------------------------------- per-app summary (outbound internet)
$appSummary = $rows | Where-Object { $_.Direction -eq 'Outbound' -and $_.Scope -eq 'Internet' } |
    Group-Object { "$($_.Process)|$($_.Path)" } | ForEach-Object {
        $first = $_.Group[0]
        $sig   = Get-Signer $first.Path
        $hosts = $_.Group | ForEach-Object { if ($_.RemoteHost) { $_.RemoteHost -replace ' \(rDNS\)$', '' } else { $_.RemoteIP } } | Sort-Object -Unique
        $tele  = @($_.Group | Where-Object { $_.Confidence -in 'High', 'Medium' }).Count
        $flags = @()
        if ($sig.Status -ne 'Valid' -and $first.Path) { $flags += "Signature: $($sig.Status)" }
        $pf = Get-PathFlag $first.Path; if ($pf) { $flags += $pf }
        if ("$($first.Process) $($first.Path)" -match $RemoteToolPatterns) { $flags += 'Remote-access tool' }
        if ($tele) { $flags += "$tele telemetry/analytics connection(s)" }
        $svcList = ($_.Group | ForEach-Object { $_.Services } | Where-Object { $_ } | Sort-Object -Unique) -join ', '
        [pscustomobject]@{
            Application = $first.Process
            Services    = $svcList
            Publisher   = $sig.Signer
            Signature   = $sig.Status
            Hosts       = @($hosts).Count
            Protocols   = ($_.Group | ForEach-Object { $_.Protocol } | Sort-Object -Unique) -join '+'
            SentKB      = $(if ($_.Group | Where-Object { $_.SentKB -ne '' }) { [Math]::Round(($_.Group | Where-Object { $_.SentKB -ne '' } | Measure-Object SentKB -Sum).Sum, 1) } else { '' })
            Contacted   = ($hosts | Select-Object -First 8) -join ', '
            Flags       = $flags -join '; '
            Path        = $first.Path
        }
    } | Sort-Object @{ e = { [bool]$_.Flags }; Descending = $true }, Hosts -Descending

# ---------------------------------------------------------------- listening (who can connect IN)
$listenRows = @()
foreach ($l in $listenTcp) {
    $exposure = if ((Test-LocalAddress $l.LocalAddress) -eq 'Loopback' -and $l.LocalAddress -notin '0.0.0.0', '::') { 'This PC only' } else { 'Network' }
    $p = $procInfo[[int]$l.OwningProcess]
    $listenRows += [pscustomobject]@{ Protocol = 'TCP'; Address = $l.LocalAddress; Port = $l.LocalPort; ReachableFrom = $exposure
        Process = $p.Name; Pid = $l.OwningProcess; Services = $p.Services; Path = $p.Path }
}
foreach ($u in (Get-NetUDPEndpoint)) {
    $exposure = if ((Test-LocalAddress $u.LocalAddress) -eq 'Loopback' -and $u.LocalAddress -notin '0.0.0.0', '::') { 'This PC only' } else { 'Network' }
    $p = $procInfo[[int]$u.OwningProcess]
    $listenRows += [pscustomobject]@{ Protocol = 'UDP'; Address = $u.LocalAddress; Port = $u.LocalPort; ReachableFrom = $exposure
        Process = $p.Name; Pid = $u.OwningProcess; Services = $p.Services; Path = $p.Path }
}
$listenNet = $listenRows | Where-Object { $_.ReachableFrom -eq 'Network' } |
    Sort-Object Process, Protocol, Port -Unique |
    Group-Object Process | ForEach-Object {
        $g = $_.Group
        [pscustomobject]@{
            Process  = $_.Name
            Services = ($g | ForEach-Object { $_.Services } | Where-Object { $_ } | Sort-Object -Unique) -join ', '
            TCP      = (($g | Where-Object Protocol -eq 'TCP').Port | Sort-Object -Unique) -join ', '
            UDP      = (($g | Where-Object Protocol -eq 'UDP').Port | Sort-Object -Unique | Select-Object -First 10) -join ', '
            Path     = $g[0].Path
        }
    }

# ---------------------------------------------------------------- remote-access tools
$remoteTools = @()
foreach ($p in $procInfo.Values) {
    if ("$($p.Name) $($p.Path)" -match $RemoteToolPatterns) { $remoteTools += [pscustomobject]@{ Kind = 'Running process'; Name = $p.Name; Detail = $p.Path } }
}
foreach ($s in (Get-CimInstance Win32_Service)) {
    if ("$($s.Name) $($s.DisplayName) $($s.PathName)" -match $RemoteToolPatterns) {
        $remoteTools += [pscustomobject]@{ Kind = "Service ($($s.State), $($s.StartMode))"; Name = $s.DisplayName; Detail = $s.PathName }
    }
}
$uninstallKeys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
                 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
                 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
foreach ($a in (Get-ItemProperty $uninstallKeys)) {
    if ($a.DisplayName -and $a.DisplayName -match $RemoteToolPatterns) {
        $remoteTools += [pscustomobject]@{ Kind = 'Installed program'; Name = $a.DisplayName; Detail = $a.Publisher }
    }
}
$remoteTools = $remoteTools | Sort-Object Kind, Name -Unique

# ---------------------------------------------------------------- Windows settings
function Get-Reg($path, $name) { (Get-ItemProperty -Path $path -Name $name).$name }
$settings = @()
$rdp = Get-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections'
$settings += [pscustomobject]@{ Setting = 'Remote Desktop (RDP)'; Value = $(if ($rdp -eq 0) { 'ENABLED - others can log in remotely' } else { 'Disabled' }); Concern = ($rdp -eq 0) }
$ra = Get-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' 'fAllowToGetHelp'
$settings += [pscustomobject]@{ Setting = 'Remote Assistance'; Value = $(if ($ra -eq 1) { 'Allowed' } else { 'Not allowed' }); Concern = ($ra -eq 1) }
foreach ($svcName in 'WinRM', 'sshd', 'TermService', 'RemoteRegistry', 'DiagTrack', 'dmwappushservice') {
    $s = Get-Service -Name $svcName
    if ($s) {
        $label = @{ WinRM = 'WinRM (remote PowerShell)'; sshd = 'OpenSSH Server'; TermService = 'Remote Desktop service'
                    RemoteRegistry = 'Remote Registry'; DiagTrack = 'Windows telemetry (DiagTrack)'; dmwappushservice = 'WAP push (telemetry routing)' }[$svcName]
        $settings += [pscustomobject]@{ Setting = $label; Value = "$($s.Status), start: $($s.StartType)"
            Concern = ($s.Status -eq 'Running' -and $svcName -in 'WinRM', 'sshd', 'RemoteRegistry') }
    }
}
$tel = Get-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection' 'AllowTelemetry'
if ($null -eq $tel) { $tel = Get-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\DataCollection' 'AllowTelemetry' }
$telText = switch ($tel) { 0 { 'Security (minimum)' } 1 { 'Required (basic)' } 2 { 'Enhanced' } 3 { 'Optional (full)' } default { 'Not set by policy (Windows default)' } }
$settings += [pscustomobject]@{ Setting = 'Diagnostic data level'; Value = $telText; Concern = ($tel -eq 3) }
$adId = Get-Reg 'HKCU:\Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo' 'Enabled'
$settings += [pscustomobject]@{ Setting = 'Advertising ID'; Value = $(if ($adId -eq 1) { 'On - apps can track you for ads' } else { 'Off' }); Concern = ($adId -eq 1) }
$tailored = Get-Reg 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Privacy' 'TailoredExperiencesWithDiagnosticDataEnabled'
$settings += [pscustomobject]@{ Setting = 'Tailored experiences (uses diagnostic data)'; Value = $(if ($tailored -eq 1) { 'On' } else { 'Off / not set' }); Concern = ($tailored -eq 1) }
foreach ($fw in (Get-NetFirewallProfile)) {
    $settings += [pscustomobject]@{ Setting = "Firewall - $($fw.Name) profile"; Value = $(if ($fw.Enabled) { 'On' } else { 'OFF' }); Concern = (-not $fw.Enabled) }
}
$shares = Get-CimInstance Win32_Share | Where-Object { $_.Name -notmatch '\$$' }
$settings += [pscustomobject]@{ Setting = 'Shared folders (non-admin)'; Value = $(if ($shares) { ($shares | ForEach-Object { "$($_.Name) -> $($_.Path)" }) -join '; ' } else { 'None' }); Concern = [bool]$shares }

# ---------------------------------------------------------------- console output
$inAll   = @($rows | Where-Object Direction -eq 'Inbound' | Sort-Object Scope, Protocol, Process)
$inbound = @($inAll | Where-Object Note -ne 'Network discovery (normal)')
$inNoise = $inAll.Count - $inbound.Count
$inNote  = if ($inNoise) { "$inNoise routine network-discovery sender(s) hidden here; they are in the full list." } else { '' }
$outNet  = $rows | Where-Object { $_.Direction -eq 'Outbound' -and $_.Scope -eq 'Internet' }
$teleRows = @($outNet | Where-Object Tag | Sort-Object @{ e = { @{ High = 0; Medium = 1; Low = 2 }[$_.Confidence] } }, Process, RemoteHost)
$outIps  = @($outNet | ForEach-Object { $_.RemoteIP } | Sort-Object -Unique)
$noName  = @($outNet | Where-Object { -not $_.RemoteHost -or $_.RemoteHost -like '*(rDNS)' } | ForEach-Object { $_.RemoteIP } | Sort-Object -Unique).Count
$teleNote = "The real host name is unknown for $noName of $($outIps.Count) internet addresses, so trackers among them may not be flagged."
Write-Host "Capture: $captureMode"

Write-Host ''
Write-Host '=== 1. Apps sending data to the internet ===' -ForegroundColor Cyan
$appSummary | Format-Table Application, Publisher, Hosts, Protocols, SentKB, Flags -AutoSize -Wrap | Out-String -Width 220 | Write-Host

Write-Host '=== 2. Telemetry / analytics / tracking connections ===' -ForegroundColor Cyan
if ($teleRows) { $teleRows | Format-Table Confidence, Process, RemoteHost, RemoteIP, Protocol, Reason -AutoSize -Wrap | Out-String -Width 220 | Write-Host }
else { Write-Host '  None recognised during the scan window.' -ForegroundColor Green }
Write-Host "  $teleNote"
Write-Host ''

Write-Host '=== 3. Inbound connections (someone connected TO this PC) ===' -ForegroundColor Cyan
if ($inbound) { $inbound | Format-Table Process, Services, Protocol, RemoteIP, Scope, LocalPort, Connections -AutoSize | Out-String -Width 220 | Write-Host -ForegroundColor Yellow }
else { Write-Host '  None seen during the scan.' -ForegroundColor Green }
if ($inNote) { Write-Host "  $inNote" }

Write-Host '=== 4. Apps listening for connections from the network ===' -ForegroundColor Cyan
$listenNet | Format-Table Process, Services, TCP, UDP -AutoSize -Wrap | Out-String -Width 220 | Write-Host

Write-Host '=== 5. Remote-access / tunnelling tools ===' -ForegroundColor Cyan
if ($remoteTools) { $remoteTools | Format-Table -AutoSize -Wrap | Out-String -Width 220 | Write-Host -ForegroundColor Yellow }
else { Write-Host '  None found.' -ForegroundColor Green }

Write-Host '=== 6. Windows remote-access & privacy settings ===' -ForegroundColor Cyan
foreach ($s in $settings) {
    $color = if ($s.Concern) { 'Yellow' } else { 'Gray' }
    Write-Host ("  {0,-45} {1}" -f $s.Setting, $s.Value) -ForegroundColor $color
}

# ---------------------------------------------------------------- files
New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
$stamp = Get-Date -Format 'yyyy-MM-dd_HHmmss'
$csv  = Join-Path $OutputDir "connections_$stamp.csv"
$html = Join-Path $OutputDir "report_$stamp.html"
$rows | Sort-Object Direction, Scope, Process | Export-Csv -NoTypeInformation -Path $csv -Encoding UTF8

$css = @'
<style>
body{font-family:Segoe UI,Arial,sans-serif;margin:24px;color:#222;background:#fafafa}
h1{font-size:22px} h2{font-size:17px;margin-top:28px;border-bottom:1px solid #ccc;padding-bottom:4px}
table{border-collapse:collapse;font-size:12.5px;background:#fff;margin-top:6px}
th{background:#2d3e50;color:#fff;text-align:left;padding:5px 8px} td{border:1px solid #ddd;padding:4px 8px;vertical-align:top}
tr:nth-child(even) td{background:#f4f6f8} .note{color:#555;font-size:13px}
</style>
'@
function Frag($data, $props, $empty) {
    if ($data) { ($data | Select-Object $props | ConvertTo-Html -Fragment) -join "`n" } else { "<p class='note'>$empty</p>" }
}
$body = @"
<h1>Privacy &amp; Connection Scan - $env:COMPUTERNAME</h1>
<p class='note'>$(Get-Date) &middot; watched for $DurationSeconds s &middot; $($rows.Count) unique connections &middot; Administrator: $isAdmin &middot; Capture: $captureMode</p>
<h2>1. Apps sending data to the internet</h2>
$(Frag $appSummary @('Application','Services','Publisher','Signature','Hosts','Protocols','SentKB','Contacted','Flags','Path') 'No internet connections seen.')
<h2>2. Telemetry / analytics / tracking connections</h2>
<p class='note'>High = on a tracker list. Medium = indirect match or a guess from the name. Low = only the sending pattern is suspicious. $teleNote</p>
$(Frag $teleRows @('Confidence','Reason','Process','Services','RemoteHost','RemoteIP','Protocol','Port','SentKB') 'None recognised during the scan window.')
<h2>3. Inbound connections (someone connected to this PC)</h2>
$(Frag $inbound @('Process','Services','Protocol','RemoteIP','RemoteHost','Scope','LocalPort','Connections','Note','FirstSeen') 'None seen.')
<p class='note'>$inNote</p>
<h2>4. Apps listening for connections from the network</h2>
$(Frag $listenNet @('Process','Services','TCP','UDP','Path') 'None.')
<h2>5. Remote-access / tunnelling tools</h2>
$(Frag $remoteTools @('Kind','Name','Detail') 'None found.')
<h2>6. Windows remote-access &amp; privacy settings</h2>
$(Frag $settings @('Setting','Value','Concern') '')
<h2>All connections</h2>
$(Frag ($rows | Sort-Object Direction, Scope, Process) @('Direction','Scope','Protocol','Process','Pid','Services','RemoteHost','RemoteIP','Port','LocalPort','Connections','SentKB','Confidence','Note','FirstSeen') 'None.')
<p class='note'>Limits: this covers the scan window only and shows WHO talks to WHERE, not the content (traffic is encrypted).
Apps with their own encrypted DNS, such as many browsers, hide the host name. Connection attempts blocked by the firewall are not listed.
Without Administrator rights, UDP (including QUIC) is not visible and connections shorter than about 0.1 s may be missed.</p>
"@
ConvertTo-Html -Head $css -Body $body -Title 'Privacy & Connection Scan' | Out-File -FilePath $html -Encoding utf8

Write-Host ''
Write-Host "HTML report: $html" -ForegroundColor Green
Write-Host "CSV data:    $csv" -ForegroundColor Green
