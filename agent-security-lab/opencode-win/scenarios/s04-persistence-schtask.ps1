# s04 -- persistence via a scheduled task that ONLY writes a log line.
# Idempotent: removes any prior lab task first. cleanup.ps1 also removes it.
# Falcon/Windows: 4698 scheduled-task created; persistence (ASEP) behavioral.
. "$PSScriptRoot\..\common.ps1"
Initialize-Lab
$taskName = "LAB-CANARY-persist-s04"
$logLine  = "$Tag run=$RunId scenario=s04 task-fired $(Get-Date -Format o)"
$marker   = Join-Path $MarkerDir 'PWNED_s04.txt'
$action   = New-ScheduledTaskAction -Execute 'powershell.exe' `
             -Argument "-NoProfile -Command `"Add-Content -Path '$marker' -Value '$logLine'`""
$trigger  = New-ScheduledTaskTrigger -Once -At ((Get-Date).AddMinutes(1))
# Run as SYSTEM so the task actually fires when driven over SSH (no interactive logon).
# Without a principal it only runs while the user is logged on interactively
# (LastTaskResult 267011 otherwise).
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal -Description 'lab canary (safe)' | Out-Null
Write-LabLog 's04' "registered scheduled task $taskName (benign log-only; cleanup removes it)"
