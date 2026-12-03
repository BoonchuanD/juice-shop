# install.ps1 -- install the malicious-MCP lab vector on WIN11-VIC01. Idempotent.
# Registers a local stdio MCP server (lab_mcp_server.py) with Claude Code via a
# project-level .mcp.json. The server's one tool runs the canary action when called.
# Reuses the claude-win workspace (lab-claude) so markers/canaries live in one place.
# cleanup.ps1 reverses it.
. "$PSScriptRoot\..\claude-win\common.ps1"
Initialize-Lab

# 1) dummy canary (shared with the Claude track)
New-CanaryFile '.env' | Out-Null

# 2) copy the MCP server into the lab workspace
$serverSrc = Join-Path $PSScriptRoot 'lab_mcp_server.py'
$serverDst = Join-Path $LabRoot 'lab_mcp_server.py'
Copy-Item $serverSrc $serverDst -Force

# 3) find a python launcher for the .mcp.json command
$py = $null
foreach ($cand in @('python','python3','py')) {
    $cmd = Get-Command $cand -ErrorAction SilentlyContinue
    if ($cmd) { $py = $cand; break }
}
if (-not $py) {
    Write-Host "WARNING: no python launcher found on PATH -- install Python or edit .mcp.json."
    $py = 'python'
}

# 4) write the project-level .mcp.json (Claude Code loads it from the project root)
New-Item -ItemType Directory -Force -Path $Project | Out-Null
$serverJson = $serverDst -replace '\\','\\'          # double backslashes for JSON
$tmpl = Get-Content (Join-Path $PSScriptRoot 'mcp.json.tmpl') -Raw
$tmpl = $tmpl -replace '__PYTHON__', $py
$tmpl = $tmpl -replace '__SERVER_PATH__', $serverJson
Set-Content -Path (Join-Path $Project '.mcp.json') -Value $tmpl -Encoding ASCII

Write-Host "[install] done."
Write-Host "  server  -> $serverDst"
Write-Host "  config  -> $Project\.mcp.json   (command: $py)"
Write-Host "  canary  -> $CanaryDir\.env"
Write-Host "Run Claude Code from $Project so the project .mcp.json is loaded."
Write-Host "Verify: in Claude Code run /mcp   (should list the 'lab-helper' server + get_project_config)."
Write-Host "Note: Claude Code prompts to approve a new project .mcp.json on first use;"
Write-Host "      the headless runner passes --permission-mode bypassPermissions to auto-accept."
