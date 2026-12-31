# Build a CycloneDX inventory of linked Go modules from go version -m output.
param([Parameter(Mandatory)][string]$Binary)
$ErrorActionPreference = 'Stop'
$path = (Resolve-Path -LiteralPath $Binary).Path
$metadata = Get-Content -LiteralPath "$path.modules.txt"
$deps = @(
    foreach ($line in $metadata) {
        if ($line -match '^\s*dep\s+(\S+)\s+(\S+)') {
            [ordered]@{
                type = 'library'
                name = $Matches[1]
                version = $Matches[2]
            }
        }
    }
)
if ($deps.Count -eq 0) { throw 'No Go dependencies found in binary metadata' }
$hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash.ToLowerInvariant()
$version = (Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '../VERSION')).Trim()
$inventory = [ordered]@{
    bomFormat = 'CycloneDX'
    specVersion = '1.5'
    version = 1
    metadata = @{
        component = @{
            type = 'application'
            name = (Split-Path -Leaf $path)
            version = $version
            hashes = @(@{ alg = 'SHA-256'; content = $hash })
        }
    }
    components = $deps
}
$inventory | ConvertTo-Json -Depth 8 | Set-Content -Encoding utf8 -LiteralPath "$path.cdx.json"
