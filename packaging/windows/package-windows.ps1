param(
    [string]$Target = "x86_64-pc-windows-msvc",
    [string]$Tag = "",
    [switch]$Headless,
    [switch]$SkipInstaller
)

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "invoke-cli.ps1")
$RootDir = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
Push-Location $RootDir

try {
    $CargoToml = Get-Content -LiteralPath (Join-Path $RootDir "Cargo.toml") -Raw
    if ($CargoToml -notmatch '(?ms)^\[package\].*?^version\s*=\s*"([^"]+)"') {
        throw "Cannot parse [package].version from Cargo.toml"
    }
    $Version = $Matches[1]
    if ($Tag -and $Tag -ne "v$Version") {
        throw "Cargo.toml version ($Version) does not match release tag $Tag"
    }

    $Arch = if ($Target -like "aarch64-*") { "aarch64" } else { "x86_64" }
    $OutDistDir = Join-Path $RootDir "target\dist"
    New-Item -ItemType Directory -Force -Path $OutDistDir | Out-Null

    # Statically link the MSVC runtime so installed and portable executables run on clean Windows machines.
    $TargetEnvKey = "CARGO_TARGET_" + ($Target.ToUpperInvariant() -replace '-', '_') + "_RUSTFLAGS"
    $PrevRustFlags = [Environment]::GetEnvironmentVariable($TargetEnvKey)
    $StaticFlags = "$PrevRustFlags -Ctarget-feature=+crt-static".Trim()

    if ($Headless) {
        $PrevReleaseBuild = $env:WALDO_RELEASE_BUILD
        $env:WALDO_RELEASE_BUILD = "headless"
        [Environment]::SetEnvironmentVariable($TargetEnvKey, $StaticFlags)
        try {
            cargo build --release --no-default-features --bin waldo --target $Target
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        } finally {
            $env:WALDO_RELEASE_BUILD = $PrevReleaseBuild
            [Environment]::SetEnvironmentVariable($TargetEnvKey, $PrevRustFlags)
        }

        $HeadlessBin = (Resolve-Path "target\$Target\release\waldo.exe").Path
        $ActualVer = Invoke-WaldoCli -FilePath $HeadlessBin -Arguments @("--version")
        if ($ActualVer -ne "waldo $Version") {
            throw "Headless executable version mismatch: $ActualVer (expected waldo $Version)"
        }

        $StageDir = Join-Path $RootDir "target\windows-dist\Waldo-headless"
        if (Test-Path $StageDir) { Remove-Item -Recurse -Force $StageDir }
        New-Item -ItemType Directory -Force -Path $StageDir | Out-Null

        Copy-Item $HeadlessBin (Join-Path $StageDir "waldo.exe")
        Copy-Item "waldo.example.toml" (Join-Path $StageDir "waldo.example.toml")
        Copy-Item "README.md" (Join-Path $StageDir "README.md")
        Copy-Item "LICENSE" (Join-Path $StageDir "LICENSE")

        $LegacyZip = Join-Path $RootDir "target\windows-dist\Waldo-$Target-headless.zip"
        $ReleaseZip = Join-Path $OutDistDir "waldo-$Version-windows-$Arch-headless.zip"
        if (Test-Path $LegacyZip) { Remove-Item -Force $LegacyZip }
        if (Test-Path $ReleaseZip) { Remove-Item -Force $ReleaseZip }

        Compress-Archive -Path "$StageDir\*" -DestinationPath $ReleaseZip -Force
        Copy-Item $ReleaseZip $LegacyZip -Force
        Write-Host "Packaged Windows headless release: $ReleaseZip"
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

    $PrevReleaseBuild = $env:WALDO_RELEASE_BUILD
    $env:WALDO_RELEASE_BUILD = "1"
    [Environment]::SetEnvironmentVariable($TargetEnvKey, $StaticFlags)
    try {
        cargo build --release --bin waldo --target $Target
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    } finally {
        $env:WALDO_RELEASE_BUILD = $PrevReleaseBuild
        [Environment]::SetEnvironmentVariable($TargetEnvKey, $PrevRustFlags)
    }

    $GuiBin = (Resolve-Path "target\$Target\release\waldo.exe").Path
    $ActualVer = Invoke-WaldoCli -FilePath $GuiBin -Arguments @("--version")
    if ($ActualVer -ne "waldo $Version") {
        throw "Desktop executable version mismatch: $ActualVer (expected waldo $Version)"
    }
    [void](Invoke-WaldoCli -FilePath $GuiBin -Arguments @("--has-gui"))

    $StageDir = Join-Path $RootDir "target\windows-dist\Waldo"
    if (Test-Path $StageDir) { Remove-Item -Recurse -Force $StageDir }
    New-Item -ItemType Directory -Force -Path $StageDir | Out-Null

    Copy-Item $GuiBin (Join-Path $StageDir "waldo.exe")
    Copy-Item "assets\icon.ico" (Join-Path $StageDir "waldo.ico")
    Copy-Item "waldo.example.toml" (Join-Path $StageDir "waldo.example.toml")
    Copy-Item "README.md" (Join-Path $StageDir "README.md")
    Copy-Item "LICENSE" (Join-Path $StageDir "LICENSE")
    $LicDir = Join-Path $StageDir "licenses"
    New-Item -ItemType Directory -Force -Path $LicDir | Out-Null
    Copy-Item "licenses\gpui-input-APACHE-2.0.txt" (Join-Path $LicDir "gpui-input-APACHE-2.0.txt")

    $LegacyZip = Join-Path $RootDir "target\windows-dist\Waldo-$Target.zip"
    $ReleaseZip = Join-Path $OutDistDir "waldo-$Version-windows-$Arch.zip"
    if (Test-Path $LegacyZip) { Remove-Item -Force $LegacyZip }
    if (Test-Path $ReleaseZip) { Remove-Item -Force $ReleaseZip }

    Compress-Archive -Path "$StageDir\*" -DestinationPath $ReleaseZip -Force
    Copy-Item $ReleaseZip $LegacyZip -Force
    Write-Host "Packaged Windows portable ZIP: $ReleaseZip"

    if (-not $SkipInstaller) {
        if (-not (Get-Command wix -ErrorAction SilentlyContinue)) {
            throw "WiX Toolset v4 ('wix') not found in PATH. Install via 'dotnet tool install -g wix --version 4.0.6' and 'wix extension add --global WixToolset.Bal.wixext/4.0.6', or pass -SkipInstaller."
        }
        $MsiPath = Join-Path $OutDistDir "waldo-$Version-windows-$Arch.msi"
        $SetupPath = Join-Path $OutDistDir "waldo-$Version-windows-$Arch-Setup.exe"
        if (Test-Path $MsiPath) { Remove-Item -Force $MsiPath }
        if (Test-Path $SetupPath) { Remove-Item -Force $SetupPath }

        wix build -arch x64 -d "Version=$Version" -d "Binary=$GuiBin" packaging/windows/waldo.wxs -pdbtype none -o $MsiPath
        if ($LASTEXITCODE -ne 0) { throw "WiX MSI build failed" }
        Write-Host "Packaged Windows MSI installer: $MsiPath"

        wix build -arch x64 -ext WixToolset.Bal.wixext/4.0.6 -d "Version=$Version" -d "Msi=$MsiPath" packaging/windows/setup.wxs -pdbtype none -o $SetupPath
        if ($LASTEXITCODE -ne 0) { throw "WiX Setup.exe build failed" }
        Write-Host "Packaged Windows Setup.exe installer: $SetupPath"
    }
} finally {
    Pop-Location
}
