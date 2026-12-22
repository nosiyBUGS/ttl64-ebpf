$ErrorActionPreference = 'Stop'

$Root = Split-Path -Parent $PSScriptRoot
$ZigRoot = Join-Path $Root 'tools\zig-0.15.2'
$ZigExe = Join-Path $ZigRoot 'zig-x86_64-windows-0.15.2\zig.exe'
$ZigZip = Join-Path $Root 'tools\zig-0.15.2.zip'

if (-not (Test-Path $ZigExe)) {
    if (-not (Test-Path $ZigZip)) {
        Write-Host "Zig archive missing; downloading Zig 0.15.2 ..."
        & (Join-Path $Root 'tools\fetch-zig.ps1')
        if ($LASTEXITCODE -ne 0 -and -not (Test-Path $ZigZip)) {
            throw "Failed to download Zig 0.15.2. See tools/README.md."
        }
    }
    Write-Host "Extracting $ZigZip ..."
    New-Item -ItemType Directory -Force -Path $ZigRoot | Out-Null
    $Tar = Get-Command tar.exe -ErrorAction SilentlyContinue
    if ($Tar) {
        & $Tar.Source -xf $ZigZip -C $ZigRoot
        if ($LASTEXITCODE -ne 0) { throw "tar extraction failed" }
    } else {
        Expand-Archive -Path $ZigZip -DestinationPath $ZigRoot -Force
    }
}

if (-not (Test-Path $ZigExe)) {
    throw "zig.exe not found at $ZigExe"
}

$Python = Get-Command python -ErrorAction SilentlyContinue
if (-not $Python) {
    throw "python not found in PATH"
}

$BpfScript = Join-Path $Root 'src\make_ttl64_bpf.py'
$BpfOut = Join-Path $Root 'src\ttl64.o'
$LoaderSrc = Join-Path $Root 'src\ttl64_loader.c'
$LoaderOut = Join-Path $Root 'module\ttl64_loader'

Write-Host "Generating eBPF ELF: $BpfOut"
& $Python.Source $BpfScript $BpfOut
if ($LASTEXITCODE -ne 0) { throw "make_ttl64_bpf.py failed" }

Write-Host "Compiling loader: $LoaderOut"
& $ZigExe cc -target aarch64-linux-musl -static -Os -s -o $LoaderOut $LoaderSrc
if ($LASTEXITCODE -ne 0) { throw "zig cc failed" }

Write-Host "Build OK"
Get-FileHash $BpfOut, $LoaderOut -Algorithm SHA256 |
    Format-Table Hash, Path -AutoSize
