# Agent notes — WinFix

Updated 2026-12-07.

## Layout

| Path | Notes |
| --- | --- |
| `Export-WinFixAudit.ps1` | Read-only evidence collector. Must stay compatible with Windows PowerShell 4.0 (Server 2012 R2): no PS 5+ syntax, compact JSON only, every check inside `Invoke-AuditCheck` with a timeout. |
| `Start-WinFixAudit.ps1` | TLS 1.2 launcher for the collector. |
| `Export-WinFixDiskDiagnostic.ps1`, `Export-WinFixBackupDiagnostic.ps1` | Targeted read-only diagnostics. |
| `app/` | Polarnite Server Audit Tool (C# 5 / .NET Framework 4.5, WinForms). Built with Framework `csc.exe` by `app/build.ps1`, which embeds the root collector. Keep the source C# 5: no string interpolation, `?.`, `nameof` or expression-bodied members. |
| `WinFixTool.ps1`, `WinFixConsole.ps1` | Repair/maintenance tool (GUI and menu). `SpaceMonger.exe` is downloaded from this repo by these scripts. |
| `WinFixTool_v2.ps1`, `install.ps1` | Earlier HTML "Max Audit" GUI and its one-line installer. |
| `tests/` | Regression scripts for the collector and diagnostics; they also pass under Windows PowerShell 5.1 (`powershell -NoProfile -File`). |
| `docs/Collector.md` | Full collector/diagnostic reference (moved out of README). |
| `tools/Invoke-PolarniteAudit.ps1` | NinjaOne script (System): installs/updates the app in ProgramData and runs `--auto`. PowerShell 4.0 compatible. |
| `.github/workflows/build-app.yml` | Builds the app on Windows, runs the render and `--auto` tests, and commits `app/dist` back to the branch. |

## Rules

- Collectors never change configuration, upload data, run backups or read credentials. Missing evidence is reported as Unavailable/TimedOut, never as a pass. The one network exception is the opt-in `-ExternalExposureCheck` (public IP to ipify and Shodan InternetDB), which must stay opt-in.
- When the collector changes: bump its version string (`WinFix audit x.y`), update `CHANGELOG.md` and `docs/Collector.md`, then rebuild `app/dist/PolarniteServerAuditTool.exe` (the GitHub Action does this on push; `app/build.ps1` locally also works) and commit the exe.
- `--auto` and the scheduled run must go through `Workflow.Submit`, the same path as the Submit button, so manual and unattended tickets stay identical.
- No secrets in the repo. Integrations (SMTP, future RMM/EDR APIs) store credentials on the server with DPAPI.
- Debug log for the older GUIs: `%TEMP%\WinFix_Debug.log`. The app logs to `C:\ProgramData\PolarniteServerAudit\logs`.
