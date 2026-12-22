$ErrorActionPreference = 'Stop'

$Root = Split-Path -Parent $PSScriptRoot
$Dest = Join-Path $Root 'tools\zig-0.15.2.zip'
$ExpectedSha = '3a0ed1e8799a2f8ce2a6e6290a9ff22e6906f8227865911fb7ddedc3cc14cb0c'
$Urls = @(
    'https://github.com/nosiyBUGS/ttl64-ebpf/releases/download/v1.0.0/zig-0.15.2.zip',
    'https://ziglang.org/download/0.15.2/zig-x86_64-windows-0.15.2.zip'
)

if (Test-Path $Dest) {
    $ExistingSha = (Get-FileHash $Dest -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($ExistingSha -eq $ExpectedSha) {
        Write-Host "Zig 0.15.2 archive already present and verified: $Dest"
        exit 0
    }
    Remove-Item $Dest -Force
}

foreach ($Url in $Urls) {
    Write-Host "Downloading $Url ..."
    try {
        $Curl = Get-Command curl.exe -ErrorAction SilentlyContinue
        if ($Curl) {
            & $Curl.Source -L --fail --retry 3 -o $Dest $Url
        } else {
            Invoke-WebRequest -Uri $Url -OutFile $Dest
        }
    } catch {
        Write-Warning $_.Exception.Message
    }
    if (Test-Path $Dest) {
        $Sha = (Get-FileHash $Dest -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($Sha -eq $ExpectedSha) {
            Write-Host "Downloaded and verified: $Dest"
            exit 0
        }
        Write-Warning "SHA-256 mismatch: $Sha"
        Remove-Item $Dest -Force
    }
}

throw "Failed to download Zig 0.15.2 (expected SHA-256 $ExpectedSha)"
