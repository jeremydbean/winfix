<#
.SYNOPSIS
NinjaOne script: run the Polarnite Server Audit unattended and print the result.

.DESCRIPTION
Installs or updates PolarniteServerAuditTool.exe in C:\ProgramData\PolarniteServerAudit\bin (the same copy the
monthly scheduled task uses), then runs it with --auto: collect, analyse and submit the ticket exactly as the
Submit button in the app would. The app's saved settings, overrides and history on this server are used, so a
manual audit and an automatic one produce the same ticket and next month's comparison.

Run as System. Windows PowerShell 4.0+ (Server 2012 R2 and later).

NinjaOne script variables (optional; environment variables of the same name also work):
  auditMode   submit (default) | draft    draft = collect and save a draft for a technician, send nothing
  force       true | false (default)      submit again even if this month was already submitted

Output: the first line is "SUMMARY | <server> | <client> | <month> | <SUBMITTED|DRAFT SAVED|SKIPPED|FAILED> | ...",
followed by the critical and warning findings. Exit codes: 0 done, 1 failed, 2 already submitted this month,
3 the app is open on the server.
#>
[CmdletBinding()]
param(
    [ValidateSet('submit', 'draft')][string]$Mode = '',
    [switch]$Force,
    [int]$TimeoutMinutes = 45
)
$ErrorActionPreference = 'Stop'
$repo = 'https://raw.githubusercontent.com/jeremydbean/winfix/main/app/dist'
$root = Join-Path $env:ProgramData 'PolarniteServerAudit'
$bin = Join-Path $root 'bin'
$exe = Join-Path $bin 'PolarniteServerAuditTool.exe'

if (-not $Mode) { $Mode = if ($env:auditMode) { $env:auditMode.Trim().ToLowerInvariant() } else { 'submit' } }
if ($Mode -notin 'submit', 'draft') { Write-Output "SUMMARY | $env:COMPUTERNAME | FAILED | auditMode must be submit or draft, not '$Mode'"; exit 1 }
if (-not $Force -and $env:force -and $env:force.Trim().ToLowerInvariant() -in 'true', 'yes', '1') { $Force = $true }

# Server 2012 R2 defaults to TLS 1.0, which GitHub refuses.
try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072 } catch { }

function Install-AuditApp {
    New-Item -ItemType Directory -Force -Path $bin | Out-Null
    $wc = New-Object Net.WebClient
    $latest = $wc.DownloadString("$repo/latest.json") | ConvertFrom-Json
    $tmp = Join-Path $env:TEMP ('PolarniteServerAuditTool-' + [guid]::NewGuid().ToString('N') + '.exe')
    $wc.DownloadFile("$repo/PolarniteServerAuditTool.exe", $tmp)
    $hash = (Get-FileHash $tmp -Algorithm SHA256).Hash
    if ($hash -ne $latest.Sha256) { Remove-Item $tmp -Force; throw "Downloaded exe failed the SHA-256 check ($hash, expected $($latest.Sha256))." }
    Move-Item $tmp $exe -Force
    Write-Output "Installed build $($latest.BuiltUtc) (collector $($latest.Collector))."
}

try {
    if (-not (Test-Path $exe)) { Install-AuditApp }
    else {
        # --update replaces the exe when GitHub has a newer build (exit 0 updated, 2 current, 1 failed).
        $u = Start-Process -FilePath $exe -ArgumentList '--update' -Wait -PassThru -WindowStyle Hidden
        if ($u.ExitCode -eq 1) { Write-Output 'Update check failed; running the installed build (see the app log).' }
    }

    $summary = Join-Path $env:TEMP ('PolarniteAudit-summary-' + [guid]::NewGuid().ToString('N') + '.txt')
    $arguments = @('--auto', '--source', 'NinjaOne', '--summary', "`"$summary`"")
    if ($Mode -eq 'draft') { $arguments += '--draft-only' }
    if ($Force) { $arguments += '--force' }

    $p = Start-Process -FilePath $exe -ArgumentList $arguments -PassThru -WindowStyle Hidden
    if (-not $p.WaitForExit($TimeoutMinutes * 60 * 1000)) {
        try { $p.Kill() } catch { }
        Write-Output "SUMMARY | $env:COMPUTERNAME | FAILED | the audit did not finish within $TimeoutMinutes minutes"
        exit 1
    }
    $code = $p.ExitCode
    if (Test-Path $summary) { Get-Content $summary -Encoding UTF8 | Write-Output; Remove-Item $summary -Force -ErrorAction SilentlyContinue }
    else { Write-Output "SUMMARY | $env:COMPUTERNAME | FAILED | no summary written (exit $code); see $root\logs" }
    exit $code
}
catch {
    Write-Output "SUMMARY | $env:COMPUTERNAME | FAILED | $($_.Exception.Message)"
    exit 1
}
