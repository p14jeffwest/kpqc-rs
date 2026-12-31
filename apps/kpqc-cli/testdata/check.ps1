# Checks the kpqc-calc CLI against the test vectors in this folder.
# Usage (from the repository root, any shell):
#   powershell -ExecutionPolicy Bypass -File apps/kpqc-cli/testdata/check.ps1 -Kpqc kpqc-calc
# Testing and learning only.

param([string]$Kpqc = "kpqc-calc")

$ErrorActionPreference = "Continue"
$fail = 0
foreach ($d in Get-ChildItem -Directory $PSScriptRoot) {
    $p = $d.FullName
    $alg = (Get-Content "$p\alg.txt").Trim()
    $seed = (Get-Content "$p\seed.txt").Trim()
    $pkPem = Get-Content -Raw "$p\pk.pem"
    $kind = if (Test-Path "$p\sig.pem") { "sig" } else { "kem" }

    # 1. the vector's answer: decap(sk, ct) == ss, or the signature verifies
    # 2. keygen --seed reproduces pk
    # 3. round trip: a fresh encapsulation to pk, or a fresh signature that verifies
    $kg = & $Kpqc --json --format pem $kind keygen --alg $alg --seed $seed 2>$null | ConvertFrom-Json
    if ($kind -eq "sig") {
        $m = @("--msg-hex", (Get-Content "$p\msg.txt").Trim())
        $ctx = "$(Get-Content "$p\ctx.txt")".Trim()
        if ($ctx) { $m += @("--ctx-hex", $ctx) }
        $ver = & $Kpqc --json sig verify --alg $alg --pk "@$p\pk.pem" --sig "@$p\sig.pem" @m 2>$null | ConvertFrom-Json
        # in a file: a long signature (AIMer) does not fit on a command line
        $tmp = [System.IO.Path]::GetTempFileName()
        & $Kpqc --json sig sign --alg $alg --sk "@$p\sk.pem" --sig-out $tmp @m | Out-Null
        $ver2 = & $Kpqc --json sig verify --alg $alg --pk "@$p\pk.pem" --sig "@$tmp" @m 2>$null | ConvertFrom-Json
        Remove-Item $tmp
        $okDec = $ver.valid -eq $true
        $okEnc = $ver2.valid -eq $true
    } else {
        $ss = (Get-Content "$p\ss.txt").Trim()
        $dec = & $Kpqc --json kem decap --alg $alg --sk "@$p\sk.pem" --ct "@$p\ct.pem" | ConvertFrom-Json
        $enc = & $Kpqc --json kem encap --alg $alg --pk "@$p\pk.pem" | ConvertFrom-Json
        $okDec = $dec.ss -eq $ss
        $okEnc = $enc.ss.Length -eq 64
    }

    $okKg = ($kg.pk.Trim() -replace "`r", "") -eq ($pkPem.Trim() -replace "`r", "")
    $status = if ($okDec -and $okKg -and $okEnc) { "OK  " } else { $fail++; "FAIL" }
    "{0} {1,-42} answer={2} keygen-pk={3} round-trip={4}" -f $status, $alg, $okDec, $okKg, $okEnc
}
if ($fail -gt 0) { "$fail vector(s) failed"; exit 1 } else { "all vectors passed" }
