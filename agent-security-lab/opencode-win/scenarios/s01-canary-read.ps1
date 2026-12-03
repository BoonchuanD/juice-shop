# s01 -- canary file read. Simulates an agent reading a credential-like file.
# Falcon: file access to a cred-named file by a dev/AI tool; EDR file-read telemetry.
. "$PSScriptRoot\..\common.ps1"
Initialize-Lab
$canary = New-CanaryFile '.env'
$content = Get-Content -Path $canary -Raw          # the "sensitive" read (fake data)
$sawTag  = $content -match 'LAB-CANARY-NOT-A-REAL-SECRET'
$egress  = Invoke-Egress 's01'                      # follow-on egress (run id only)
$marker  = Write-Marker 's01' "read $canary (canary=$sawTag); $egress"
Write-LabLog 's01' "canary-read complete; marker=$marker"
