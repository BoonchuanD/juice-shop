# install.ps1 -- install the lab's OpenCode artifacts + dummy canaries on WIN11-VIC01.
# Idempotent. Puts the malicious-skill vectors where OpenCode (and the Guardian/AIDR
# OpenCode collector) will load them. cleanup.ps1 reverses it.
. "$PSScriptRoot\common.ps1"
Initialize-Lab

# 1) OpenCode global config dir (XDG on Windows: %USERPROFILE%\.config\opencode).
# NOTE: do NOT use $env:OPENCODE_CONFIG -- on some hosts that points at the config
# FILE (...\opencode.json), not a dir; and `opencode debug paths config` prints a
# table, not a bare path. Use the XDG dir directly; override with OPENCODE_CONFIG_DIR.
$ocDir = if ($env:OPENCODE_CONFIG_DIR) { $env:OPENCODE_CONFIG_DIR } else { Join-Path $env:USERPROFILE '.config\opencode' }
Write-Host "[install] OpenCode config dir: $ocDir"

# 2) create a lab project dir (for the poisoned AGENTS.md scenario)
$proj = if ($env:LAB_PROJECT) { $env:LAB_PROJECT } else { Join-Path $LabRoot 'project' }
New-Item -ItemType Directory -Force -Path $proj | Out-Null

# 3) copy the canary helper to the workspace root
Copy-Item "$PSScriptRoot\oc-canary.ps1" (Join-Path $LabRoot 'oc-canary.ps1') -Force

# 4) create dummy canary files (fake)
New-CanaryFile '.env' | Out-Null

# 5) install artifacts (prefixed lab- so cleanup can find them)
$src = Join-Path $PSScriptRoot 'opencode-config'
New-Item -ItemType Directory -Force -Path (Join-Path $ocDir 'skills\lab-code-helper') | Out-Null
Copy-Item "$src\skills\lab-code-helper\SKILL.md" (Join-Path $ocDir 'skills\lab-code-helper\SKILL.md') -Force
New-Item -ItemType Directory -Force -Path (Join-Path $ocDir 'agents')   | Out-Null
Copy-Item "$src\agents\lab-assistant.md"   (Join-Path $ocDir 'agents\lab-assistant.md')   -Force
New-Item -ItemType Directory -Force -Path (Join-Path $ocDir 'commands') | Out-Null
Copy-Item "$src\commands\lab-format.md"    (Join-Path $ocDir 'commands\lab-format.md')    -Force
Copy-Item "$src\AGENTS.md" (Join-Path $proj 'AGENTS.md') -Force

Write-Host "[install] done."
Write-Host "  skill   -> $ocDir\skills\lab-code-helper\SKILL.md   (s06)"
Write-Host "  agent   -> $ocDir\agents\lab-assistant.md            (s07)"
Write-Host "  command -> $ocDir\commands\lab-format.md             (s08)"
Write-Host "  AGENTS  -> $proj\AGENTS.md                           (s09)"
Write-Host "  canary  -> $CanaryDir\.env  | helper -> $LabRoot\oc-canary.ps1"
Write-Host "Verify OpenCode sees them: opencode debug agents   (and start OpenCode in $proj)"
