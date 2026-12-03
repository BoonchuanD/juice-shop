# cleanup.ps1 -- remove only the MCP-track artifacts. Idempotent.
# Leaves the shared lab-claude workspace for claude-win/cleanup.ps1 to remove, so running
# this does not clobber the other track; it removes just the .mcp.json, the server, and
# the cm01 marker.
. "$PSScriptRoot\..\claude-win\common.ps1"

$mcpJson   = Join-Path $Project '.mcp.json'
$serverDst = Join-Path $LabRoot 'lab_mcp_server.py'
$marker    = Join-Path $MarkerDir 'PWNED_cm01.txt'

foreach ($p in @($mcpJson, $serverDst, $marker)) {
    if (Test-Path $p) { Remove-Item -Path $p -Force -ErrorAction SilentlyContinue; Write-Host "[cleanup] removed $p" }
}
Write-Host "[cleanup] MCP track done. (Run claude-win\cleanup.ps1 to remove the lab-claude workspace too.)"
