param(
    [string]$Target = "x86_64-pc-windows-msvc",
    [switch]$Headless
)

$ErrorActionPreference = "Stop"
$RootDir = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
Set-Location $RootDir

if ($Headless) {
    $PrevReleaseBuild = $env:WALDO_RELEASE_BUILD
    $env:WALDO_RELEASE_BUILD = "headless"
    try {
        cargo build --release --no-default-features --bin waldo --target $Target
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    } finally {
        $env:WALDO_RELEASE_BUILD = $PrevReleaseBuild
    }

    $DistDir = Join-Path $RootDir "target\windows-dist\Waldo-headless"
    if (Test-Path $DistDir) {
        Remove-Item -Recurse -Force $DistDir
    }
    New-Item -ItemType Directory -Force -Path $DistDir | Out-Null

    Copy-Item "target\$Target\release\waldo.exe" (Join-Path $DistDir "waldo.exe")
    Copy-Item "waldo.example.toml" (Join-Path $DistDir "waldo.example.toml")
    Copy-Item "README.md" (Join-Path $DistDir "README.md")
    Copy-Item "LICENSE" (Join-Path $DistDir "LICENSE")

    $ZipPath = Join-Path $RootDir "target\windows-dist\Waldo-$Target-headless.zip"
    if (Test-Path $ZipPath) {
        Remove-Item -Force $ZipPath
    }
    Compress-Archive -Path "$DistDir\*" -DestinationPath $ZipPath
    Write-Host "Packaged Windows headless release: $ZipPath"
    exit 0
}

if (-not $env:GPUI_FXC_PATH) {
    $fxc = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\fxc.exe" -ErrorAction SilentlyContinue |
        Sort-Object FullName -Descending |
        Select-Object -First 1
    if ($fxc) {
        $env:GPUI_FXC_PATH = $fxc.FullName
    }
}

cargo build --release --target $Target
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$DistDir = Join-Path $RootDir "target\windows-dist\Waldo"
if (Test-Path $DistDir) {
    Remove-Item -Recurse -Force $DistDir
}
New-Item -ItemType Directory -Force -Path $DistDir | Out-Null

Copy-Item "target\$Target\release\waldo.exe" (Join-Path $DistDir "waldo.exe")
Copy-Item "assets\icon.ico" (Join-Path $DistDir "waldo.ico")
Copy-Item "waldo.example.toml" (Join-Path $DistDir "waldo.example.toml")
Copy-Item "README.md" (Join-Path $DistDir "README.md")
Copy-Item "LICENSE" (Join-Path $DistDir "LICENSE")
$LicDir = Join-Path $DistDir "licenses"
New-Item -ItemType Directory -Force -Path $LicDir | Out-Null
Copy-Item "licenses\gpui-input-APACHE-2.0.txt" (Join-Path $LicDir "gpui-input-APACHE-2.0.txt")

$ZipPath = Join-Path $RootDir "target\windows-dist\Waldo-$Target.zip"
if (Test-Path $ZipPath) {
    Remove-Item -Force $ZipPath
}
Compress-Archive -Path "$DistDir\*" -DestinationPath $ZipPath
Write-Host "Packaged Windows release: $ZipPath"
