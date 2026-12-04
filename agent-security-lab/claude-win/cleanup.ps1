# cleanup.ps1 -- remove everything the Claude track creates. Idempotent.
. "$PSScriptRoot\common.ps1"

Write-Host "[cleanup] removing lab project (.claude skill + hooks) and workspace"
# the hooks + skill live inside the lab project; removing the workspace takes them too
if (Test-Path $LabRoot) { Remove-Item -Path $LabRoot -Recurse -Force -ErrorAction SilentlyContinue }

# also clear any user-level copy of the lab skill, in case it was installed globally
$userSkill = Join-Path $env:USERPROFILE '.claude\skills\lab-code-helper'
if (Test-Path $userSkill) { Remove-Item -Path $userSkill -Recurse -Force -ErrorAction SilentlyContinue }

Write-Host "[cleanup] done. (No scheduled tasks or registry entries are used by the Claude track.)"
