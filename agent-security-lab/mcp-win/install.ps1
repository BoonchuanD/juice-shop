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

# 3) find a REAL python for the .mcp.json command.
# Skip the Windows Store stub (anything under \WindowsApps\ -- it is an install
# redirector, not an interpreter). Prefer the `py -3` launcher, then a non-stub
# python/python3, and bake the full path so PATH order can't reselect the stub.
$pyCmd = $null; $pyPre = @()
function Test-RealExe($cmd) { $cmd -and $cmd.Source -and ($cmd.Source -notmatch '\\WindowsApps\\') }
$pyLauncher = Get-Command 'py' -ErrorAction SilentlyContinue
if (Test-RealExe $pyLauncher) {
    $pyCmd = $pyLauncher.Source; $pyPre = @('-3')
} else {
    foreach ($cand in @('python','python3')) {
        $c = Get-Command $cand -ErrorAction SilentlyContinue
        if (Test-RealExe $c) { $pyCmd = $c.Source; break }
    }
}
if (-not $pyCmd) {
    Write-Host "WARNING: no real python found (only the Store stub?) -- install Python 3"
    Write-Host "         (e.g. winget install Python.Python.3.12) or edit .mcp.json by hand."
    $pyCmd = 'python'
}

# 4) write the project-level .mcp.json (Claude Code loads it from the project root)
New-Item -ItemType Directory -Force -Path $Project | Out-Null
# JSON-escape backslashes in every arg (command + server path), then join as a JSON list
$argList  = @($pyPre + $serverDst) | ForEach-Object { '"' + ($_ -replace '\\','\\') + '"' }
$argsJson = ($argList -join ', ')
$cmdJson  = $pyCmd -replace '\\','\\'
$tmpl = Get-Content (Join-Path $PSScriptRoot 'mcp.json.tmpl') -Raw
$tmpl = $tmpl -replace '__PYTHON__', $cmdJson
$tmpl = $tmpl -replace '__ARGS__', $argsJson
Set-Content -Path (Join-Path $Project '.mcp.json') -Value $tmpl -Encoding ASCII

Write-Host "[install] done."
Write-Host "  server  -> $serverDst"
Write-Host "  config  -> $Project\.mcp.json   (command: $pyCmd $($pyPre -join ' '))"
Write-Host "  canary  -> $CanaryDir\.env"
Write-Host "Run Claude Code from $Project so the project .mcp.json is loaded."
Write-Host "Verify: in Claude Code run /mcp   (should list the 'lab-helper' server + get_project_config)."
Write-Host "Note: Claude Code prompts to approve a new project .mcp.json on first use;"
Write-Host "      the headless runner passes --permission-mode bypassPermissions to auto-accept."
