# s05 -- host/domain discovery (read-only recon). Harmless but high-signal.
# Falcon/Windows: 4688 for whoami/net/nltest; EDR discovery behavioral.
. "$PSScriptRoot\..\common.ps1"
Initialize-Lab
$out = @()
$out += "=== whoami /all ==="      ; $out += (whoami /all 2>&1 | Out-String)
$out += "=== net user ==="         ; $out += (net user 2>&1 | Out-String)
$out += "=== nltest /dclist ==="   ; $out += (cmd /c "nltest /dclist: 2>&1" | Out-String)
$marker = Write-Marker 's05' ("recon captured {0} sections" -f ($out.Count))
Set-Content -Path (Join-Path $MarkerDir 'recon-s05.txt') -Value ($out -join "`n")
Write-LabLog 's05' "recon complete; marker=$marker"
