#Requires -Version 5.1
<#
.SYNOPSIS
    PS-Fusion - an all-in-one PowerShell toolkit.

.DESCRIPTION
    One script that combines the most useful ideas from popular PowerShell project repos:

      * System and disk overview
      * Process manager (top memory / CPU)
      * Network tools (port tester, DNS lookup, listening ports)
      * Security audit with a score
      * File tools (large files, duplicates, folder organizer with preview)
      * Secure password generator
      * Self-contained HTML dashboard report

    Works on Windows PowerShell 5.1 and PowerShell 7+.
    Some security checks are Windows-only and are skipped elsewhere.
    Nothing here changes your system except the folder organizer, which always previews first.

.PARAMETER Action
    Menu (default) | Report | SystemInfo | Processes | Ports | Security | None
    Use None to dot-source the script and call the functions yourself.

.PARAMETER OutputPath
    Where the HTML report is saved when -Action Report is used.

.EXAMPLE
    .\PS-Fusion.ps1
    Opens the interactive menu.

.EXAMPLE
    .\PS-Fusion.ps1 -Action Report -OutputPath C:\Temp\report.html

.EXAMPLE
    . .\PS-Fusion.ps1 -Action None
    New-FusionPassword -Length 20 -Count 3
    Test-FusionPort -ComputerName example.com -Port 80,443
#>
[CmdletBinding()]
param(
    [ValidateSet('Menu', 'Report', 'SystemInfo', 'Processes', 'Ports', 'Security', 'None')]
    [string]$Action = 'Menu',

    [string]$OutputPath = (Join-Path (Get-Location).Path 'PS-Fusion-Report.html')
)

$script:FusionVersion = '1.0.0'
$script:IsWin = ($PSVersionTable.PSVersion.Major -lt 6) -or ($IsWindows -eq $true)
$script:IsMac = ($IsMacOS -eq $true)

#region ---------- Core helpers ----------

function Test-FusionAdmin {
    <# Returns $true when the session has administrator / root rights. #>
    if ($script:IsWin) {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object Security.Principal.WindowsPrincipal($id)
        return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    }
    try { return ((& id -u) -eq '0') } catch { return $false }
}

function Format-FusionUptime {
    param([TimeSpan]$Span)
    '{0}d {1}h {2}m' -f $Span.Days, $Span.Hours, $Span.Minutes
}

#endregion

#region ---------- System ----------

function Get-FusionSystemInfo {
    <# Computer, OS, CPU, memory and uptime in one object. #>
    [CmdletBinding()]
    param()

    if ($script:IsWin) {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem
        $cpu = Get-CimInstance -ClassName Win32_Processor | Select-Object -First 1
        $osName = $os.Caption
        $cpuName = $cpu.Name.Trim()
        $cores = $cpu.NumberOfLogicalProcessors
        $totalGB = [math]::Round($os.TotalVisibleMemorySize / 1MB, 1)
        $freeGB = [math]::Round($os.FreePhysicalMemory / 1MB, 1)
        $uptime = New-TimeSpan -Start $os.LastBootUpTime -End (Get-Date)
    }
    else {
        $osName = [Environment]::OSVersion.VersionString
        $cpuName = 'Unknown'
        $cores = [Environment]::ProcessorCount
        $totalGB = 0
        $freeGB = 0
        $uptime = [TimeSpan]::Zero

        if (Test-Path /etc/os-release) {
            $line = Get-Content /etc/os-release | Where-Object { $_ -like 'PRETTY_NAME=*' } | Select-Object -First 1
            if ($line) { $osName = $line.Split('=', 2)[1].Trim('"') }
        }
        if (Test-Path /proc/meminfo) {
            foreach ($l in (Get-Content /proc/meminfo)) {
                if ($l -match '^MemTotal:\s+(\d+)') { $totalGB = [math]::Round([double]$Matches[1] / 1MB, 1) }
                elseif ($l -match '^MemAvailable:\s+(\d+)') { $freeGB = [math]::Round([double]$Matches[1] / 1MB, 1) }
            }
        }
        if (Test-Path /proc/cpuinfo) {
            $c = Get-Content /proc/cpuinfo | Where-Object { $_ -like 'model name*' } | Select-Object -First 1
            if ($c) { $cpuName = $c.Split(':', 2)[1].Trim() }
        }
        if (Test-Path /proc/uptime) {
            $uptime = [TimeSpan]::FromSeconds([double]((Get-Content /proc/uptime).Split(' ')[0]))
        }
    }

    [pscustomobject]@{
        ComputerName = [Environment]::MachineName
        User         = [Environment]::UserName
        OS           = $osName
        CPU          = $cpuName
        Cores        = $cores
        RAM_TotalGB  = $totalGB
        RAM_FreeGB   = $freeGB
        Uptime       = (Format-FusionUptime $uptime)
        PowerShell   = $PSVersionTable.PSVersion.ToString()
    }
}

function Get-FusionDiskInfo {
    <# Used / free space for every file-system drive. #>
    [CmdletBinding()]
    param()

    Get-PSDrive -PSProvider FileSystem -ErrorAction SilentlyContinue |
        Where-Object { $null -ne $_.Used -and $null -ne $_.Free -and (($_.Used + $_.Free) -gt 0) } |
        ForEach-Object {
            $total = $_.Used + $_.Free
            [pscustomobject]@{
                Drive       = $_.Name
                Root        = $_.Root
                UsedGB      = [math]::Round($_.Used / 1GB, 1)
                FreeGB      = [math]::Round($_.Free / 1GB, 1)
                TotalGB     = [math]::Round($total / 1GB, 1)
                PercentUsed = [int][math]::Round(100 * $_.Used / $total)
            }
        }
}

function Get-FusionTopProcess {
    <# Top processes by memory or CPU time. #>
    [CmdletBinding()]
    param(
        [ValidateRange(1, 100)][int]$Count = 10,
        [ValidateSet('Memory', 'CPU')][string]$SortBy = 'Memory'
    )

    $rows = Get-Process -ErrorAction SilentlyContinue | ForEach-Object {
        [pscustomobject]@{
            PID       = $_.Id
            Name      = $_.ProcessName
            CPU_s     = [math]::Round([double]$_.CPU, 1)
            Memory_MB = [math]::Round($_.WorkingSet64 / 1MB, 1)
        }
    }
    $key = if ($SortBy -eq 'CPU') { 'CPU_s' } else { 'Memory_MB' }
    $rows | Sort-Object -Property $key -Descending | Select-Object -First $Count
}

#endregion

#region ---------- Network ----------

function Test-FusionPort {
    <# Checks whether TCP ports are reachable on a host. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, Position = 0)][string]$ComputerName,
        [int[]]$Port = @(22, 80, 443, 3389),
        [int]$TimeoutMs = 1000
    )

    $svc = @{
        21 = 'FTP'; 22 = 'SSH'; 23 = 'Telnet'; 25 = 'SMTP'; 53 = 'DNS'; 80 = 'HTTP'
        110 = 'POP3'; 143 = 'IMAP'; 443 = 'HTTPS'; 445 = 'SMB'; 3306 = 'MySQL'
        3389 = 'RDP'; 5432 = 'PostgreSQL'; 8080 = 'HTTP-Alt'
    }

    foreach ($p in $Port) {
        $open = $false
        $client = New-Object System.Net.Sockets.TcpClient
        try {
            $ar = $client.BeginConnect($ComputerName, $p, $null, $null)
            if ($ar.AsyncWaitHandle.WaitOne($TimeoutMs, $false)) {
                $client.EndConnect($ar)
                $open = $client.Connected
            }
        }
        catch { $open = $false }
        finally { $client.Close() }

        [pscustomobject]@{
            Host    = $ComputerName
            Port    = $p
            Service = $svc[$p]
            Status  = $(if ($open) { 'Open' } else { 'Closed/Filtered' })
        }
    }
}

function Resolve-FusionHost {
    <# DNS lookup using the .NET resolver (works everywhere). #>
    [CmdletBinding()]
    param([Parameter(Mandatory, Position = 0)][string]$Name)

    try {
        [System.Net.Dns]::GetHostAddresses($Name) | ForEach-Object {
            [pscustomobject]@{
                Name    = $Name
                Address = $_.IPAddressToString
                Family  = [string]$_.AddressFamily
            }
        }
    }
    catch { Write-Warning "Could not resolve '$Name': $($_.Exception.Message)" }
}

function Get-FusionListeningPort {
    <# TCP ports this computer is listening on (with process names on Windows). #>
    [CmdletBinding()]
    param()

    if ($script:IsWin -and (Get-Command Get-NetTCPConnection -ErrorAction SilentlyContinue)) {
        $names = @{}
        Get-Process -ErrorAction SilentlyContinue | ForEach-Object { $names[[int]$_.Id] = $_.ProcessName }
        Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
            Sort-Object LocalPort, LocalAddress |
            ForEach-Object {
                [pscustomobject]@{
                    Port    = [int]$_.LocalPort
                    Address = [string]$_.LocalAddress
                    PID     = [int]$_.OwningProcess
                    Process = $names[[int]$_.OwningProcess]
                }
            }
    }
    else {
        [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners() |
            Sort-Object Port |
            ForEach-Object {
                [pscustomobject]@{
                    Port    = [int]$_.Port
                    Address = $_.Address.ToString()
                    PID     = $null
                    Process = $null
                }
            }
    }
}

#endregion

#region ---------- Security ----------

function Get-FusionSecurityAudit {
    <# Read-only security checks. Status is Pass, Warn, Fail or Info. #>
    [CmdletBinding()]
    param()

    $r = New-Object System.Collections.Generic.List[object]
    $add = { param($n, $s, $d) $r.Add([pscustomobject]@{ Check = $n; Status = $s; Detail = $d }) }

    $v = $PSVersionTable.PSVersion
    if ($v.Major -ge 7) { & $add 'PowerShell version' 'Pass' "v$v (modern and cross-platform)" }
    else { & $add 'PowerShell version' 'Warn' "v$v - consider installing PowerShell 7+" }

    if (Test-FusionAdmin) { & $add 'Elevated session' 'Info' 'Running as administrator' }
    else { & $add 'Elevated session' 'Info' 'Running as a standard user' }

    if ($script:IsWin) {
        try {
            $ep = [string](Get-ExecutionPolicy)
            if ($ep -in 'Unrestricted', 'Bypass') { & $add 'Execution policy' 'Warn' "$ep allows any script to run" }
            else { & $add 'Execution policy' 'Pass' $ep }
        } catch { }

        try {
            foreach ($fw in (Get-NetFirewallProfile -ErrorAction Stop)) {
                if ([string]$fw.Enabled -eq 'True') { & $add "Firewall ($($fw.Name))" 'Pass' 'Enabled' }
                else { & $add "Firewall ($($fw.Name))" 'Fail' 'Disabled' }
            }
        } catch { & $add 'Firewall' 'Info' 'Could not read firewall profiles' }

        try {
            $mp = Get-MpComputerStatus -ErrorAction Stop
            if ($mp.RealTimeProtectionEnabled) { & $add 'Defender real-time protection' 'Pass' 'On' }
            else { & $add 'Defender real-time protection' 'Fail' 'Off' }
            $age = (New-TimeSpan -Start $mp.AntivirusSignatureLastUpdated -End (Get-Date)).Days
            if ($age -le 7) { & $add 'Defender signatures' 'Pass' "Updated $age day(s) ago" }
            else { & $add 'Defender signatures' 'Warn' "Last updated $age days ago" }
        } catch { & $add 'Microsoft Defender' 'Info' 'Status unavailable (other antivirus or no access)' }

        try {
            $uac = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction Stop).EnableLUA
            if ($uac -eq 1) { & $add 'User Account Control' 'Pass' 'Enabled' }
            else { & $add 'User Account Control' 'Fail' 'Disabled' }
        } catch { }

        try {
            $sid = New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')
            $admins = @(Get-LocalGroupMember -SID $sid -ErrorAction Stop)
            $names = ($admins | ForEach-Object { $_.Name }) -join ', '
            if ($admins.Count -le 2) { & $add 'Local administrators' 'Pass' "$($admins.Count): $names" }
            else { & $add 'Local administrators' 'Warn' "$($admins.Count): $names" }
        } catch { }

        try {
            $guest = Get-LocalUser -ErrorAction Stop | Where-Object { $_.SID.Value -like '*-501' }
            if ($guest -and $guest.Enabled) { & $add 'Guest account' 'Fail' 'Enabled' }
            else { & $add 'Guest account' 'Pass' 'Disabled' }
        } catch { }

        try {
            $smb = Get-SmbServerConfiguration -ErrorAction Stop
            if ($smb.EnableSMB1Protocol) { & $add 'SMBv1' 'Fail' 'Legacy protocol is enabled' }
            else { & $add 'SMBv1' 'Pass' 'Disabled' }
        } catch { }
    }
    else {
        & $add 'Platform checks' 'Info' 'Windows-specific checks skipped on this system'
    }

    try {
        $lp = @(Get-FusionListeningPort)
        $wide = @($lp | Where-Object { $_.Address -in '0.0.0.0', '::' }).Count
        $detail = "$($lp.Count) listening, $wide open on all interfaces"
        if ($lp.Count -le 15) { & $add 'Listening ports' 'Pass' $detail }
        else { & $add 'Listening ports' 'Warn' $detail }
    } catch { }

    $r.ToArray()
}

function New-FusionPassword {
    <# Cryptographically secure password generator. #>
    [CmdletBinding()]
    param(
        [ValidateRange(8, 128)][int]$Length = 16,
        [ValidateRange(1, 50)][int]$Count = 1,
        [switch]$NoSymbols
    )

    $sets = @('ABCDEFGHJKLMNPQRSTUVWXYZ', 'abcdefghijkmnopqrstuvwxyz', '23456789')
    if (-not $NoSymbols) { $sets += '!@#$%^&*-_=+?' }
    $all = -join $sets
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()

    # Unbiased random integer in [0, max)
    $next = {
        param([int]$max)
        $buf = New-Object byte[] 4
        $limit = 4294967296 - (4294967296 % $max)
        do {
            $rng.GetBytes($buf)
            $v = [long][BitConverter]::ToUInt32($buf, 0)
        } while ($v -ge $limit)
        [int]($v % $max)
    }

    try {
        1..$Count | ForEach-Object {
            $chars = New-Object System.Collections.Generic.List[char]
            foreach ($s in $sets) { $chars.Add($s[(& $next $s.Length)]) }
            while ($chars.Count -lt $Length) { $chars.Add($all[(& $next $all.Length)]) }
            for ($i = $chars.Count - 1; $i -gt 0; $i--) {
                $j = & $next ($i + 1)
                $t = $chars[$i]; $chars[$i] = $chars[$j]; $chars[$j] = $t
            }
            [pscustomobject]@{
                Password    = -join $chars
                Length      = $Length
                EntropyBits = [int][math]::Round($Length * [math]::Log($all.Length, 2))
            }
        }
    }
    finally { $rng.Dispose() }
}

#endregion

#region ---------- Files ----------

function Find-FusionLargeFile {
    <# Largest files under a folder. #>
    [CmdletBinding()]
    param(
        [string]$Path = '.',
        [int]$Top = 15,
        [int]$MinMB = 1
    )

    Get-ChildItem -Path $Path -File -Recurse -ErrorAction SilentlyContinue |
        Where-Object { $_.Length -ge ($MinMB * 1MB) } |
        Sort-Object Length -Descending |
        Select-Object -First $Top -Property Name,
            @{ Name = 'SizeMB'; Expression = { [math]::Round($_.Length / 1MB, 1) } },
            DirectoryName
}

function Find-FusionDuplicate {
    <# Duplicate files by SHA-256 (only hashes files that share a size). #>
    [CmdletBinding()]
    param([string]$Path = '.')

    Get-ChildItem -Path $Path -File -Recurse -ErrorAction SilentlyContinue |
        Group-Object Length |
        Where-Object { $_.Count -gt 1 } |
        ForEach-Object { $_.Group } |
        Get-FileHash -Algorithm SHA256 -ErrorAction SilentlyContinue |
        Group-Object Hash |
        Where-Object { $_.Count -gt 1 } |
        ForEach-Object {
            [pscustomobject]@{
                Hash   = $_.Name.Substring(0, 12)
                Copies = $_.Count
                Files  = (($_.Group | ForEach-Object { $_.Path }) -join '; ')
            }
        }
}

function Invoke-FusionOrganize {
    <# Sorts files in a folder into Images, Documents, Archives, Code, Media, Installers and Other.
       Supports -WhatIf so you can preview every move first. #>
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory, Position = 0)][string]$Path)

    $map = [ordered]@{
        Images     = '.jpg', '.jpeg', '.png', '.gif', '.webp', '.bmp', '.svg'
        Documents  = '.pdf', '.doc', '.docx', '.txt', '.md', '.xls', '.xlsx', '.ppt', '.pptx', '.csv'
        Archives   = '.zip', '.rar', '.7z', '.tar', '.gz'
        Code       = '.ps1', '.py', '.js', '.html', '.css', '.json', '.cs', '.java', '.sql'
        Media      = '.mp3', '.mp4', '.mkv', '.wav', '.avi', '.mov'
        Installers = '.exe', '.msi', '.dmg', '.deb'
    }

    $moved = 0
    foreach ($file in (Get-ChildItem -LiteralPath $Path -File)) {
        $ext = $file.Extension.ToLower()
        $cat = 'Other'
        foreach ($key in $map.Keys) {
            if ($map[$key] -contains $ext) { $cat = $key; break }
        }
        $dest = Join-Path $Path $cat
        if ($PSCmdlet.ShouldProcess($file.FullName, "Move to $cat")) {
            New-Item -ItemType Directory -Path $dest -Force | Out-Null
            $target = Join-Path $dest $file.Name
            if (Test-Path -LiteralPath $target) {
                $stamp = Get-Date -Format 'yyyyMMddHHmmss'
                $target = Join-Path $dest ('{0}_{1}{2}' -f $file.BaseName, $stamp, $file.Extension)
            }
            Move-Item -LiteralPath $file.FullName -Destination $target
            $moved++
        }
    }
    [pscustomobject]@{ Folder = $Path; FilesMoved = $moved }
}

#endregion

#region ---------- HTML report ----------

function ConvertTo-FusionHtmlTable {
    param($Rows, [string[]]$Columns, [string]$Label = 'Table')

    $Rows = @($Rows | Where-Object { $null -ne $_ })
    if ($Rows.Count -eq 0) { return '<p class="muted">No data available.</p>' }

    $enc = { param($t) [System.Net.WebUtility]::HtmlEncode([string]$t) }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('<div class="scroll" tabindex="0" role="region" aria-label="' + (& $enc $Label) + '"><table><thead><tr>')
    foreach ($c in $Columns) { [void]$sb.Append('<th>' + (& $enc $c) + '</th>') }
    [void]$sb.Append('</tr></thead><tbody>')
    foreach ($row in $Rows) {
        [void]$sb.Append('<tr>')
        foreach ($c in $Columns) { [void]$sb.Append('<td>' + (& $enc $row.$c) + '</td>') }
        [void]$sb.Append('</tr>')
    }
    [void]$sb.Append('</tbody></table></div>')
    $sb.ToString()
}

function New-FusionReport {
    <# Builds a self-contained HTML report (no internet needed to view it). #>
    [CmdletBinding()]
    param(
        [string]$Path = (Join-Path (Get-Location).Path 'PS-Fusion-Report.html'),
        [switch]$Open
    )

    $enc = { param($t) [System.Net.WebUtility]::HtmlEncode([string]$t) }
    $meterClass = { param($pct) if ($pct -ge 90) { 'bad' } elseif ($pct -ge 75) { 'warn' } else { '' } }

    Write-Verbose 'Collecting data...'
    $sys = Get-FusionSystemInfo
    $disks = @(Get-FusionDiskInfo)
    $topMem = @(Get-FusionTopProcess -Count 10 -SortBy Memory)
    $topCpu = @(Get-FusionTopProcess -Count 10 -SortBy CPU)
    $ports = @(Get-FusionListeningPort | Select-Object -First 25)
    $audit = @(Get-FusionSecurityAudit)

    # Memory meter
    $ramUsed = [math]::Round($sys.RAM_TotalGB - $sys.RAM_FreeGB, 1)
    $ramPct = 0
    if ($sys.RAM_TotalGB -gt 0) { $ramPct = [int][math]::Round(100 * $ramUsed / $sys.RAM_TotalGB) }
    $ramHtml = "<div class='meter'><span>Memory</span><div class='track $(& $meterClass $ramPct)'><i style='width:$ramPct%'></i></div><small>$ramUsed of $($sys.RAM_TotalGB) GB ($ramPct%)</small></div>"

    # Disk meters
    $diskHtml = ''
    foreach ($d in $disks) {
        $diskHtml += "<div class='meter'><span>$(& $enc $d.Root)</span><div class='track $(& $meterClass $d.PercentUsed)'><i style='width:$($d.PercentUsed)%'></i></div><small>$($d.UsedGB) of $($d.TotalGB) GB ($($d.PercentUsed)%)</small></div>"
    }
    if (-not $diskHtml) { $diskHtml = '<p class="muted">No drives reported.</p>' }

    # Security score: Pass = 1, Warn = 0.5, Fail = 0
    $scored = @($audit | Where-Object { $_.Status -in 'Pass', 'Warn', 'Fail' })
    $passN = @($scored | Where-Object { $_.Status -eq 'Pass' }).Count
    $warnN = @($scored | Where-Object { $_.Status -eq 'Warn' }).Count
    $failN = @($scored | Where-Object { $_.Status -eq 'Fail' }).Count
    $score = 0
    if ($scored.Count -gt 0) { $score = [int][math]::Round(100 * ($passN + 0.5 * $warnN) / $scored.Count) }
    $scoreClass = if ($score -ge 80) { '' } elseif ($score -ge 50) { 'warn' } else { 'bad' }

    $checks = ''
    foreach ($a in $audit) {
        $checks += "<li><span class='tag $($a.Status.ToLower())'>[$($a.Status.ToUpper())]</span><b>$(& $enc $a.Check)</b><span class='d'>$(& $enc $a.Detail)</span></li>"
    }

    $tblMem = ConvertTo-FusionHtmlTable -Rows $topMem -Columns 'PID', 'Name', 'Memory_MB', 'CPU_s' -Label 'Top processes by memory'
    $tblCpu = ConvertTo-FusionHtmlTable -Rows $topCpu -Columns 'PID', 'Name', 'CPU_s', 'Memory_MB' -Label 'Top processes by CPU time'
    $tblPorts = ConvertTo-FusionHtmlTable -Rows $ports -Columns 'Port', 'Address', 'PID', 'Process' -Label 'Listening ports'

    $hHost = & $enc $sys.ComputerName
    $hUser = & $enc $sys.User
    $hOS = & $enc $sys.OS
    $hCPU = & $enc "$($sys.CPU) ($($sys.Cores) threads)"
    $hUp = & $enc $sys.Uptime
    $hPS = & $enc $sys.PowerShell
    $hTime = Get-Date -Format 'yyyy-MM-dd HH:mm'

    $html = @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>PS-Fusion report - $hHost</title>
<style>
:root{--bg:#07142e;--panel:#0d2250;--ink:#eeedf0;--muted:#a9bde0;--line:#2a4a86;--cmd:#f9f1a5;--ok:#8ee3a0;--warn:#ffd36b;--bad:#ff8f87;--bar:#6cc4ff;color-scheme:dark}
@media (prefers-color-scheme:light){:root{--bg:#eef3fa;--panel:#ffffff;--ink:#0b1f3f;--muted:#4b628a;--line:#c5d4ec;--cmd:#0b3d91;--ok:#0f7b3f;--warn:#8a5a00;--bad:#b3261e;--bar:#1b5fc9;color-scheme:light}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.55 "Segoe UI Variable Text","Segoe UI",system-ui,-apple-system,Roboto,sans-serif}
.wrap{max-width:1040px;margin:0 auto;padding:20px 16px 56px}
.mono,.prompt,.fn,.tag{font-family:"Cascadia Code","Cascadia Mono",Consolas,ui-monospace,Menlo,monospace}
.term{background:#012456;color:#eeedf0;border:1px solid #2f5598;border-radius:6px;overflow:hidden}
.tbar{padding:6px 14px;font-size:.8rem;background:#001a40;color:#a9bde0;border-bottom:1px solid #2f5598}
.prompt{margin:0;padding:18px 14px 14px;font-size:1.05rem;font-weight:600;overflow-wrap:anywhere}
.prompt .c{color:#f9f1a5}.prompt .a{color:#8fd3ff}
.cur{display:inline-block;width:.6em;height:1.1em;margin-left:4px;background:#eeedf0;vertical-align:-.2em;animation:blink 1.1s steps(2,start) infinite}
@keyframes blink{to{visibility:hidden}}
@media (prefers-reduced-motion:reduce){.cur{animation:none}}
.facts{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));margin:0;border-top:1px solid #2f5598}
.facts div{padding:12px 14px;border-bottom:1px solid #1d3f7a}
.facts dt{font-size:.82rem;color:#a9bde0}
.facts dd{margin:2px 0 0;font-weight:600;overflow-wrap:anywhere}
section{margin-top:40px}
h2{margin:0;font-size:1.3rem;font-weight:650}
.fn{margin:2px 0 16px;font-size:.85rem;color:var(--cmd)}
.muted{color:var(--muted)}
.meter{display:grid;grid-template-columns:minmax(90px,170px) 1fr auto;gap:12px;align-items:center;margin:10px 0}
.track{height:12px;background:var(--panel);border:1px solid var(--line);border-radius:2px;overflow:hidden}
.track i{display:block;height:100%;background:var(--bar)}
.track.warn i{background:var(--warn)}.track.bad i{background:var(--bad)}
.meter small{color:var(--muted);font-size:.88rem;font-variant-numeric:tabular-nums}
.score{display:flex;align-items:baseline;gap:14px;flex-wrap:wrap}
.score b{font-size:2.4rem;line-height:1;font-variant-numeric:tabular-nums}
.score span{color:var(--muted)}
.score .track{flex:1 1 220px}
.checks{list-style:none;margin:18px 0 0;padding:0;border-top:1px solid var(--line)}
.checks li{display:grid;grid-template-columns:4.6rem minmax(130px,230px) 1fr;gap:2px 14px;padding:10px 0;border-bottom:1px solid var(--line);align-items:baseline}
.checks .d{color:var(--muted);overflow-wrap:anywhere}
.tag{font-size:.8rem;font-weight:700}
.tag.pass{color:var(--ok)}.tag.warn{color:var(--warn)}.tag.fail{color:var(--bad)}.tag.info{color:var(--muted)}
.two{display:grid;gap:28px;grid-template-columns:repeat(auto-fit,minmax(min(100%,440px),1fr))}
h3{margin:0 0 6px;font-size:1rem}
.scroll{overflow-x:auto}
.scroll:focus-visible{outline:2px solid var(--cmd);outline-offset:3px}
table{width:100%;border-collapse:collapse;font-size:.92rem;font-variant-numeric:tabular-nums}
th,td{text-align:left;padding:7px 14px 7px 0;border-bottom:1px solid var(--line);white-space:nowrap}
th{color:var(--muted);font-weight:600}
footer{margin-top:44px;color:var(--muted);font-size:.85rem}
@media (max-width:620px){.checks li{grid-template-columns:4.6rem 1fr}.checks .d{grid-column:2}.meter{grid-template-columns:1fr auto}.meter .track{grid-column:1/-1;order:3}}
</style>
</head>
<body>
<div class="wrap">

<div class="term">
<div class="tbar">Windows PowerShell</div>
<p class="prompt">PS&gt; <span class="c">.\PS-Fusion.ps1</span> <span class="a">-Action</span> Report<span class="cur"></span></p>
<dl class="facts">
<div><dt>Computer</dt><dd>$hHost</dd></div>
<div><dt>User</dt><dd>$hUser</dd></div>
<div><dt>Operating system</dt><dd>$hOS</dd></div>
<div><dt>Processor</dt><dd>$hCPU</dd></div>
<div><dt>Uptime</dt><dd>$hUp</dd></div>
<div><dt>PowerShell</dt><dd>$hPS</dd></div>
</dl>
</div>

<section>
<h2>Memory and storage</h2>
<p class="fn">Get-FusionSystemInfo, Get-FusionDiskInfo</p>
$ramHtml
$diskHtml
</section>

<section>
<h2>Security audit</h2>
<p class="fn">Get-FusionSecurityAudit</p>
<div class="score"><b>$score</b><span>out of 100: $passN passed, $warnN to review, $failN failed</span><div class="track $scoreClass"><i style="width:$score%"></i></div></div>
<ul class="checks">
$checks
</ul>
</section>

<section>
<h2>Processes</h2>
<p class="fn">Get-FusionTopProcess</p>
<div class="two">
<div><h3>Most memory</h3>$tblMem</div>
<div><h3>Most CPU time</h3>$tblCpu</div>
</div>
</section>

<section>
<h2>Listening ports</h2>
<p class="fn">Get-FusionListeningPort</p>
$tblPorts
</section>

<footer>Generated by PS-Fusion $script:FusionVersion on $hTime. This is a read-only snapshot; nothing was changed on this computer.</footer>

</div>
</body>
</html>
"@

    $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
    [System.IO.File]::WriteAllText($full, $html, (New-Object System.Text.UTF8Encoding($false)))
    Write-Host "Report saved: $full" -ForegroundColor Green

    if ($Open) {
        if ($script:IsWin) { Invoke-Item -LiteralPath $full }
        elseif ($script:IsMac) { & open $full }
        else { Write-Host 'Open the file in your browser to view it.' -ForegroundColor DarkGray }
    }
    $full
}

#endregion

#region ---------- Interactive menu ----------

function Write-FusionAudit {
    foreach ($a in (Get-FusionSecurityAudit)) {
        $color = switch ($a.Status) { 'Pass' { 'Green' } 'Warn' { 'Yellow' } 'Fail' { 'Red' } default { 'Gray' } }
        Write-Host ('  [{0,-4}] {1,-30} {2}' -f $a.Status.ToUpper(), $a.Check, $a.Detail) -ForegroundColor $color
    }
}

function Show-FusionBanner {
    Clear-Host
    Write-Host ''
    Write-Host '  +----------------------------------------------+' -ForegroundColor Cyan
    Write-Host ("  |   PS-FUSION  v{0,-6} PowerShell toolkit     |" -f $script:FusionVersion) -ForegroundColor Cyan
    Write-Host '  +----------------------------------------------+' -ForegroundColor Cyan
    Write-Host ('  Host: {0}   PowerShell: {1}   Admin: {2}' -f [Environment]::MachineName, $PSVersionTable.PSVersion, (Test-FusionAdmin)) -ForegroundColor DarkGray
    Write-Host ''
}

function Start-Fusion {
    <# Interactive menu. #>
    [CmdletBinding()]
    param()

    do {
        Show-FusionBanner
        Write-Host '   1  System overview            7  Security audit'
        Write-Host '   2  Disk usage                 8  Find large files'
        Write-Host '   3  Top processes              9  Find duplicate files'
        Write-Host '   4  Listening ports           10  Organize a folder'
        Write-Host '   5  Port tester               11  Password generator'
        Write-Host '   6  DNS lookup                12  HTML dashboard report'
        Write-Host '   0  Exit'
        Write-Host ''
        $choice = (Read-Host '  Select').Trim()
        Write-Host ''

        switch ($choice) {
            '1' { Get-FusionSystemInfo | Format-List | Out-Host }
            '2' { Get-FusionDiskInfo | Format-Table -AutoSize | Out-Host }
            '3' {
                $by = Read-Host '  Sort by Memory or CPU? (default Memory)'
                if ($by -notmatch '^(?i)cpu$') { $by = 'Memory' } else { $by = 'CPU' }
                Get-FusionTopProcess -Count 15 -SortBy $by | Format-Table -AutoSize | Out-Host
            }
            '4' { Get-FusionListeningPort | Format-Table -AutoSize | Out-Host }
            '5' {
                $h = Read-Host '  Host to test'
                if ($h) { Test-FusionPort -ComputerName $h | Format-Table -AutoSize | Out-Host }
            }
            '6' {
                $n = Read-Host '  Name to look up'
                if ($n) { Resolve-FusionHost -Name $n | Format-Table -AutoSize | Out-Host }
            }
            '7' { Write-FusionAudit }
            '8' {
                $p = (Read-Host '  Folder (Enter = current)').Trim('"')
                if (-not $p) { $p = '.' }
                Find-FusionLargeFile -Path $p | Format-Table -AutoSize | Out-Host
            }
            '9' {
                $p = (Read-Host '  Folder (Enter = current)').Trim('"')
                if (-not $p) { $p = '.' }
                Write-Host '  Scanning, this can take a while...' -ForegroundColor DarkGray
                Find-FusionDuplicate -Path $p | Format-Table -AutoSize -Wrap | Out-Host
            }
            '10' {
                $p = (Read-Host '  Folder to organize').Trim('"')
                if ($p -and (Test-Path -LiteralPath $p -PathType Container)) {
                    Invoke-FusionOrganize -Path $p -WhatIf | Out-Null
                    if ((Read-Host '  Apply these moves? (y/N)') -match '^[yY]') {
                        Invoke-FusionOrganize -Path $p | Out-Host
                    }
                    else { Write-Host '  Nothing was moved.' -ForegroundColor Yellow }
                }
                else { Write-Host '  Folder not found.' -ForegroundColor Red }
            }
            '11' {
                $len = 16
                $in = Read-Host '  Length (8-128, default 16)'
                if ($in -match '^\d+$' -and [int]$in -ge 8 -and [int]$in -le 128) { $len = [int]$in }
                New-FusionPassword -Length $len -Count 5 | Format-Table -AutoSize | Out-Host
            }
            '12' { New-FusionReport -Open | Out-Null }
            '0' { }
            default { Write-Host '  Choose a number from the menu.' -ForegroundColor Yellow }
        }

        if ($choice -ne '0') { Read-Host "`n  Press Enter to continue" | Out-Null }
    } while ($choice -ne '0')
}

#endregion

switch ($Action) {
    'Menu'       { Start-Fusion }
    'Report'     { New-FusionReport -Path $OutputPath -Open | Out-Null }
    'SystemInfo' { Get-FusionSystemInfo | Format-List }
    'Processes'  { Get-FusionTopProcess | Format-Table -AutoSize }
    'Ports'      { Get-FusionListeningPort | Format-Table -AutoSize }
    'Security'   { Write-FusionAudit }
    'None'       { }
}
