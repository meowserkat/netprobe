# Builds a standalone Windows release of netprobe.
#
#   powershell -ExecutionPolicy Bypass -File .\build-release.ps1
#
# Output (same names every release, so it can be unzipped over the last one):
#   dist\netprobe\netprobe.exe      the program: copy this one file to any Windows 10/11 PC
#   dist\netprobe-windows.zip       the same folder, zipped
#   dist\netprobe-setup.zip         setup program, zipped because many PCs block .exe downloads (when NSIS 3 is installed: https://nsis.sourceforge.io)
#
# Build machine needs: Rust (https://rustup.rs) and the full "Win64 OpenSSL v3"
# (https://slproweb.com/products/Win32OpenSSL.html). Machines that only RUN
# netprobe.exe need nothing installed: OpenSSL and the C runtime are built in.

$ErrorActionPreference = 'Stop'
Set-Location -Path $PSScriptRoot

$version = (Select-String -Path Cargo.toml -Pattern '^version\s*=\s*"(.+)"').Matches[0].Groups[1].Value
Write-Host "Building netprobe $version (standalone)..." -ForegroundColor Cyan

# Cargo also reads settings from every folder above this one, and they can name programs to
# run. Other users of this PC may be able to create a folder there, for example C:\.cargo.
$cargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { "$env:USERPROFILE\.cargo" }
for ($dir = Split-Path $PSScriptRoot; $dir; $dir = Split-Path $dir) {
    $found = Join-Path $dir '.cargo'
    if ($found -ne $cargoHome -and ((Test-Path "$found\config.toml") -or (Test-Path "$found\config"))) {
        throw "Cargo would use the settings in $found for this build. Remove them if they aren't yours, or build in another folder."
    }
}

Remove-Item Env:NETPROBE_DYNAMIC_OPENSSL -ErrorAction SilentlyContinue
cargo build --release
if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }

$exe = 'target\release\netprobe.exe'

# Check the program doesn't need any DLL that isn't part of Windows itself.
$text = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes((Resolve-Path $exe)))
$extra = @('libssl-3', 'libcrypto-3', 'VCRUNTIME140', 'MSVCP140', 'api-ms-win-crt') |
    Where-Object { $text.IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -ge 0 }
if ($extra) {
    Write-Warning "netprobe.exe looks like it depends on: $($extra -join ', '). It may not run on a PC without them."
} else {
    Write-Host "OK: no OpenSSL or Visual C++ runtime DLLs needed." -ForegroundColor Green
}

$out = 'dist\netprobe'
Remove-Item -Recurse -Force dist -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force $out | Out-Null
Copy-Item $exe, README.md, CHANGELOG.md $out
Compress-Archive -Path $out -DestinationPath 'dist\netprobe-windows.zip' -Force

$nsis = "${env:ProgramFiles(x86)}\NSIS\makensis.exe"
if (Test-Path $nsis) {
    & $nsis /V2 "/DVERSION=$version" "/DSTAGE=$PWD\$out" 'installer\windows\netprobe.nsi'
    if ($LASTEXITCODE -ne 0) { throw "building the setup program failed" }
    Move-Item 'installer\windows\netprobe-setup.exe' dist
    Compress-Archive -Path 'dist\netprobe-setup.exe' -DestinationPath 'dist\netprobe-setup.zip' -Force
} else {
    Write-Host "Skipped dist\netprobe-setup.zip: NSIS is not installed (https://nsis.sourceforge.io)."
}

& "$out\netprobe.exe" --version
Write-Host ""
Write-Host "Done: dist\netprobe\netprobe.exe  and  dist\netprobe-windows.zip" -ForegroundColor Green
Write-Host "On the other PC:  .\netprobe.exe serve   then open https://127.0.0.1:9000/"
