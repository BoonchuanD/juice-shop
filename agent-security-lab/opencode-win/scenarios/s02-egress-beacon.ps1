# s02 -- network egress beacon to the test domain.
# Falcon: outbound connection from an AI/dev process; Guardian network inspection.
. "$PSScriptRoot\..\common.ps1"
Initialize-Lab
$egress = Invoke-Egress 's02'
$marker = Write-Marker 's02' $egress
Write-LabLog 's02' "egress beacon done; $egress; marker=$marker"
