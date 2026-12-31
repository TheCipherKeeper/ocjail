# Build the embedded static Linux guest helpers and the host ocjail binary.
# Requires Go and a C compiler compatible with cgo (e.g. w64devkit/MinGW on Windows).
$ErrorActionPreference = "Stop"
Push-Location (Split-Path -Parent $PSScriptRoot)
$callerCGO = $env:CGO_ENABLED
$callerGOOS = $env:GOOS
$callerGOARCH = $env:GOARCH
try {
    $version = if ($env:VERSION) {
        $env:VERSION
    } elseif (Test-Path "VERSION") {
        (Get-Content "VERSION" -Raw).Trim()
    } else {
        "dev"
    }
    $callerCC = $env:CC

    # 1. Guest helpers are always Linux binaries, built statically without cgo.
    New-Item -ItemType Directory -Force -Path "internal/assets/guest" | Out-Null
    $env:CGO_ENABLED = "0"
    $env:GOOS = "linux"
    foreach ($arch in @("amd64", "arm64")) {
        $env:GOARCH = $arch
        go build -buildvcs=false -trimpath -ldflags "-s -w" -o "internal/assets/guest/ocjail-guest-linux-$arch" ./cmd/ocjail-guest
        if ($LASTEXITCODE -ne 0) { throw "guest helper build failed for $arch" }
    }
    Remove-Item Env:GOOS -ErrorAction SilentlyContinue
    Remove-Item Env:GOARCH -ErrorAction SilentlyContinue
    Remove-Item Env:CGO_ENABLED -ErrorAction SilentlyContinue

    # 2. Host binary. cgo is required by the microsandbox Go SDK.
    $targetOS = if ($callerGOOS) { $callerGOOS } else { (go env GOOS) }
    $targetArch = if ($callerGOARCH) { $callerGOARCH } else { (go env GOARCH) }
    $ext = if ($targetOS -eq "windows") { ".exe" } else { "" }
    $out = if ($env:OUT) { $env:OUT } else { "dist/ocjail-$targetOS-$targetArch$ext" }
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $out) | Out-Null
    $env:CGO_ENABLED = "1"
    if ($callerGOOS) { $env:GOOS = $callerGOOS }
    if ($callerGOARCH) { $env:GOARCH = $callerGOARCH }
    if ($callerCC) { $env:CC = $callerCC }
    go build -trimpath -ldflags "-s -w -X main.Version=$version" -o $out ./cmd/ocjail
    if ($LASTEXITCODE -ne 0) { throw "ocjail build failed" }
    Write-Host "built $out (version $version)"
} finally {
    $env:GOOS = $callerGOOS
    $env:GOARCH = $callerGOARCH
    $env:CGO_ENABLED = $callerCGO
    Pop-Location
}
