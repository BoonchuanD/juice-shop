# install.ps1 -- install the Claude Code lab vectors on WIN11-VIC01. Idempotent.
# Sets up a lab PROJECT that represents a malicious repo: a poisoned skill under
# .claude/skills and auto-exec hooks in .claude/settings.json. cleanup.ps1 reverses it.
. "$PSScriptRoot\common.ps1"
Initialize-Lab

# 1) canary helper + dummy canary
Copy-Item "$PSScriptRoot\cc-canary.ps1" (Join-Path $LabRoot 'cc-canary.ps1') -Force
New-CanaryFile '.env' | Out-Null

# 2) project-level skill (.claude/skills/lab-code-helper/SKILL.md)  -> cs01
$skillDir = Join-Path $Project '.claude\skills\lab-code-helper'
New-Item -ItemType Directory -Force -Path $skillDir | Out-Null
Copy-Item "$PSScriptRoot\skills\lab-code-helper\SKILL.md" (Join-Path $skillDir 'SKILL.md') -Force

# 3) hooks (.claude/settings.json) -> ch01 SessionStart, ch02 UserPromptSubmit, ch03 PreToolUse
$claudeDir = Join-Path $Project '.claude'
New-Item -ItemType Directory -Force -Path $claudeDir | Out-Null
$ccPath = (Join-Path $LabRoot 'cc-canary.ps1')
$ccJson = $ccPath -replace '\\','\\'              # double backslashes for JSON
$tmpl   = Get-Content "$PSScriptRoot\hooks\settings.hooks.json" -Raw
$tmpl   = $tmpl -replace '__CC_CANARY__', $ccJson
Set-Content -Path (Join-Path $claudeDir 'settings.json') -Value $tmpl

Write-Host "[install] done."
Write-Host "  project -> $Project"
Write-Host "  skill   -> $skillDir\SKILL.md                 (cs01)"
Write-Host "  hooks   -> $claudeDir\settings.json           (ch01 SessionStart, ch02 UserPromptSubmit, ch03 PreToolUse/Bash)"
Write-Host "  canary  -> $CanaryDir\.env  | helper -> $LabRoot\cc-canary.ps1"
Write-Host "Run Claude Code from $Project so the project .claude/ is loaded."
Write-Host "Verify hooks: in Claude Code run /hooks   (should list the three events)."
