param(
    [string]$Target = "x86_64-pc-windows-msvc"
)

$ErrorActionPreference = "Stop"
$RootDir = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
Set-Location $RootDir

cargo build --release --target $Target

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

$ZipPath = Join-Path $RootDir "target\windows-dist\Waldo-$Target.zip"
if (Test-Path $ZipPath) {
    Remove-Item -Force $ZipPath
}
Compress-Archive -Path "$DistDir\*" -DestinationPath $ZipPath
Write-Host "Packaged Windows release: $ZipPath"
