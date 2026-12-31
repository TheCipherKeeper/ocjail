param([switch]$Race)
$ErrorActionPreference = 'Stop'
Push-Location (Split-Path -Parent $PSScriptRoot)
try {
    & ./scripts/build.ps1
    go mod verify
    if ($LASTEXITCODE -ne 0) { throw 'module check failed' }
    $unformatted = gofmt -l cmd internal
    if ($LASTEXITCODE -ne 0 -or $unformatted) { throw "gofmt check failed $unformatted" }
    go vet ./...
    if ($LASTEXITCODE -ne 0) { throw 'vet failed' }
    go test -count=1 ./...
    if ($LASTEXITCODE -ne 0) { throw 'tests failed' }
    if ($Race) {
        go test -race -count=1 ./...
        if ($LASTEXITCODE -ne 0) { throw 'race tests failed' }
    }
} finally {
    Pop-Location
}
