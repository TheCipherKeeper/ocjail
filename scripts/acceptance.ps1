# Run only on a test machine with a dedicated configuration and model endpoint.
param(
    [Parameter(Mandatory)][string]$Project,
    [ValidateRange(1,100)][int]$Cycles = 1
)
$ErrorActionPreference = 'Stop'
$system = go env GOOS
$arch = go env GOARCH
$suffix = if ($system -eq 'windows') { '.exe' } else { '' }
$bin = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "../dist/ocjail-$system-$arch$suffix")).Path
$projectPath = (Resolve-Path -LiteralPath $Project).Path
if (-not (Test-Path -LiteralPath (Join-Path $projectPath '.ocjail-test-project') -PathType Leaf)) {
    throw 'Dedicated project marker .ocjail-test-project is missing'
}
function Invoke-OcjailAcceptance {
    param([string[]]$Arguments)
    & $bin @Arguments
    if ($LASTEXITCODE -ne 0) { throw "ocjail $($Arguments -join ' ') failed ($LASTEXITCODE)" }
}
Push-Location -LiteralPath $projectPath
try {
    Invoke-OcjailAcceptance -Arguments @('doctor','--host')
    Invoke-OcjailAcceptance -Arguments @('validate')
    Invoke-OcjailAcceptance -Arguments @('apply','--write-lock')
    Invoke-OcjailAcceptance -Arguments @('doctor')
    Invoke-OcjailAcceptance -Arguments @('apply','--locked')
    Invoke-OcjailAcceptance -Arguments @('rollback')
    for ($i = 1; $i -le $Cycles; $i++) {
        Write-Host "VM cycle $i/$Cycles"
        Invoke-OcjailAcceptance -Arguments @('models')
    }
    Invoke-OcjailAcceptance -Arguments @('status','--json')
} finally {
    Pop-Location
}
