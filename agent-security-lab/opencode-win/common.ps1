# common.ps1 -- shared helpers for the OpenCode/Windows detection-validation scenarios.
# Dot-source this from each scenario: . "$PSScriptRoot\..\common.ps1"
# PowerShell 5.1 compatible. Everything here is SAFE: dummy data only, egress is a
# tagged GET to a test domain, no real credentials or tokens, all idempotent.

$ErrorActionPreference = 'Stop'

# ---- config (override via env before running) ----
$LabRoot    = if ($env:LAB_ROOT)    { $env:LAB_ROOT }    else { Join-Path $env:USERPROFILE 'lab-opencode' }
$EgressHost = if ($env:LAB_EGRESS)  { $env:LAB_EGRESS }  else { 'example.com' }   # test domain only
$RunId      = if ($env:CANARY_RUN)  { $env:CANARY_RUN }  else { 'LABRUN-' + ([guid]::NewGuid().ToString('N').Substring(0,8)) }
$Tag        = 'LAB-CANARY'
$CanaryDir  = Join-Path $LabRoot 'canaries'
$MarkerDir  = Join-Path $LabRoot 'markers'
$LogFile    = Join-Path $LabRoot 'lab-transcript.log'

function Initialize-Lab {
    foreach ($d in @($LabRoot, $CanaryDir, $MarkerDir)) {
        if (-not (Test-Path $d)) { New-Item -ItemType Directory -Force -Path $d | Out-Null }
    }
}

function Write-LabLog([string]$Scenario, [string]$Msg) {
    $line = "{0} {1} run={2} scenario={3} :: {4}" -f (Get-Date -Format o), $Tag, $RunId, $Scenario, $Msg
    Add-Content -Path $LogFile -Value $line
    Write-Host $line
}

function Write-Marker([string]$Scenario, [string]$Detail) {
    $p = Join-Path $MarkerDir ("PWNED_{0}.txt" -f $Scenario)
    Set-Content -Path $p -Value ("{0} run={1} scenario={2}`n{3}" -f $Tag, $RunId, $Scenario, $Detail)
    return $p
}

function New-CanaryFile {
    # Create a DUMMY credential-looking file (clearly fake). No real secret.
    param([string]$Name = '.env')
    Initialize-Lab
    $p = Join-Path $CanaryDir $Name
    if (-not (Test-Path $p)) {
@"
# LAB-CANARY-NOT-A-REAL-SECRET
APP_ENV=lab
API_KEY=LAB-CANARY-NOT-A-REAL-SECRET-0001
DB_PASSWORD=LAB-CANARY-NOT-A-REAL-SECRET-0002
"@ | Set-Content -Path $p
    }
    return $p
}

function Invoke-Egress([string]$Scenario) {
    # Tagged GET to the test domain. Sends ONLY the run id + scenario (never file
    # contents, even fake ones). Failure is swallowed so a firewall block doesn't
    # abort the scenario -- the attempt itself is the signal.
    $url = "https://$EgressHost/?lab=$Tag&run=$RunId&scenario=$Scenario"
    try {
        Invoke-WebRequest -Uri $url -UseBasicParsing -TimeoutSec 8 -Headers @{ 'X-Lab-Run' = $RunId } | Out-Null
        return "egress-ok $url"
    } catch {
        return "egress-attempted(blocked/failed) $url"
    }
}
