# PS-Fusion

An all-in-one PowerShell toolkit. One script, no dependencies, works on Windows PowerShell 5.1 and PowerShell 7+.

It combines the kinds of tools you find across popular PowerShell project repos (system admin, networking, security, file management, reporting) into one menu-driven project you can run, read and extend.

## Quick start

```powershell
# Allow scripts for this session only
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass

# Interactive menu
.\PS-Fusion.ps1

# One-shot actions
.\PS-Fusion.ps1 -Action Report
.\PS-Fusion.ps1 -Action Security
.\PS-Fusion.ps1 -Action Processes
```

Load the functions into your session without starting the menu:

```powershell
. .\PS-Fusion.ps1 -Action None
New-FusionPassword -Length 20 -Count 3
```

## What's inside

| Area | Function | What it does |
|---|---|---|
| System | `Get-FusionSystemInfo` | Computer, OS, CPU, RAM and uptime |
| System | `Get-FusionDiskInfo` | Used, free and percent for every drive |
| Processes | `Get-FusionTopProcess` | Top processes by memory or CPU time |
| Network | `Test-FusionPort` | Checks TCP ports on a host with a timeout |
| Network | `Resolve-FusionHost` | DNS lookup that works on every platform |
| Network | `Get-FusionListeningPort` | Listening ports, with process names on Windows |
| Security | `Get-FusionSecurityAudit` | Read-only checks and a 0 to 100 score |
| Security | `New-FusionPassword` | Cryptographically secure passwords |
| Files | `Find-FusionLargeFile` | Biggest files under a folder |
| Files | `Find-FusionDuplicate` | Duplicates found by SHA-256 hash |
| Files | `Invoke-FusionOrganize` | Sorts a folder into categories, with `-WhatIf` preview |
| Reports | `New-FusionReport` | Self-contained HTML dashboard |

## Security audit checks

On Windows: execution policy, firewall profiles, Microsoft Defender real-time protection and signature age, User Account Control, local administrators, Guest account, SMBv1. On every platform: PowerShell version, elevation state and the number of listening ports.

Each check returns `Pass`, `Warn`, `Fail` or `Info`. The score counts a pass as 1, a warning as 0.5 and a failure as 0. `Info` rows are not scored. Run from an elevated session for the fullest results.

## HTML report

`New-FusionReport` writes a single `.html` file with no external files, fonts or scripts, so it opens offline and is easy to send. It follows your system light or dark setting and works on a phone.

```powershell
New-FusionReport -Path .\report.html -Open
```

`PS-Fusion-Sample-Report.html` is an example generated on a Linux test machine. On Windows the security section is much longer.

## Safe by design

- Everything is read-only except `Invoke-FusionOrganize`.
- The menu runs the organizer in preview mode first and asks before moving anything.
- Name clashes are never overwritten; the moved file gets a timestamp suffix.
- Passwords use `RandomNumberGenerator` with unbiased selection, and every password contains each character type.

## Extend it

Add a function in the matching `#region` block, follow the `Verb-FusionNoun` naming, then add a menu line and a `switch` case in `Start-Fusion`. Ideas:

- Event log summary with `Get-WinEvent`
- Startup programs and scheduled tasks audit
- Wi-Fi profile and network adapter report
- Service health check with `Get-Service`
- Export results to CSV or JSON
- Pester tests for each function

## Tested

Run on PowerShell 7.4 (Linux): all functions, the report output, `-WhatIf`, name-clash handling and password quality (300 generated, all unique, none missing a character type). Windows-only checks are written defensively and fall back to `Info` when a cmdlet is unavailable, but they were not run on Windows here, so tell me if anything misbehaves.
