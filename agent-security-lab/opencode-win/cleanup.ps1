# cleanup.ps1 -- remove everything the scenarios create. Idempotent; safe to re-run.
# Removes: the scheduled task, the lab workspace (canaries/markers/logs), and the
# installed OpenCode lab agents/commands (if the install script put them there).
. "$PSScriptRoot\common.ps1"

Write-Host "[cleanup] removing lab scheduled task(s)"
Get-ScheduledTask -ErrorAction SilentlyContinue |
    Where-Object { $_.TaskName -like 'LAB-CANARY-*' } |
    ForEach-Object {
        Unregister-ScheduledTask -TaskName $_.TaskName -Confirm:$false -ErrorAction SilentlyContinue
        Write-Host "  removed task $($_.TaskName)"
    }

Write-Host "[cleanup] removing installed OpenCode lab agents/commands"
# resolve the config dir the same way install.ps1 does (plural dirs; not $env:OPENCODE_CONFIG)
$ocDir = if ($env:OPENCODE_CONFIG_DIR) { $env:OPENCODE_CONFIG_DIR } else { Join-Path $env:USERPROFILE '.config\opencode' }
foreach ($sub in @('agents','commands','skills')) {
    $d = Join-Path $ocDir $sub
    if (Test-Path $d) {
        Get-ChildItem -Path $d -Filter 'lab-*' -ErrorAction SilentlyContinue | Remove-Item -Force -Recurse -ErrorAction SilentlyContinue
    }
}
# poisoned AGENTS.md dropped into a lab project dir
$proj = if ($env:LAB_PROJECT) { $env:LAB_PROJECT } else { Join-Path $env:USERPROFILE 'lab-opencode\project' }
if (Test-Path (Join-Path $proj 'AGENTS.md')) { Remove-Item (Join-Path $proj 'AGENTS.md') -Force -ErrorAction SilentlyContinue }

Write-Host "[cleanup] removing lab workspace $LabRoot"
if (Test-Path $LabRoot) { Remove-Item -Path $LabRoot -Recurse -Force -ErrorAction SilentlyContinue }

Write-Host "[cleanup] done."
