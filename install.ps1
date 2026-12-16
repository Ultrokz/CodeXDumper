[CmdletBinding()]
param(
    [switch]$Run,
    [switch]$Build
)

$ErrorActionPreference = "Stop"

$RepoRaw = if ($env:CODEX_RAW_URL) { $env:CODEX_RAW_URL } else { "https://raw.githubusercontent.com/Ultrokz/CodexLibDumper/main" }
$RepoApi = "https://api.github.com/repos/Ultrokz/CodexLibDumper/releases/latest"
$RepoGit = if ($env:CODEX_GIT_URL) { $env:CODEX_GIT_URL } else { "https://github.com/Ultrokz/CodexLibDumper.git" }
$InstallDir = if ($env:CODEX_HOME) { $env:CODEX_HOME } else { Join-Path $env:LOCALAPPDATA "CodexLibDumper" }
$DumpersDir = Join-Path $InstallDir "Dumpers"
$BinDir = Join-Path $InstallDir "bin"
$ExePath = Join-Path $DumpersDir "CodexLibDumper.exe"
$BatPath = Join-Path $InstallDir "Auto.bat"

Write-Host "[*] Installing CodexLibDumper into $InstallDir..." -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path $DumpersDir, $BinDir | Out-Null

Write-Host "[*] Downloading Auto.bat launcher..." -ForegroundColor Cyan
Invoke-WebRequest -UseBasicParsing -Uri "$RepoRaw/Auto.bat" -OutFile $BatPath

$BinaryReady = $false

if (-not $Build) {
    try {
        $rel = Invoke-RestMethod -UseBasicParsing -Uri $RepoApi -Headers @{ "Accept" = "application/vnd.github+json" }
        $asset = $rel.assets | Where-Object { $_.name -match '^CodexLibDumper.*\.exe$' } | Select-Object -First 1
        if ($asset) {
            Write-Host "[*] Downloading release binary $($asset.name)..." -ForegroundColor Cyan
            Invoke-WebRequest -UseBasicParsing -Uri $asset.browser_download_url -OutFile $ExePath
            $BinaryReady = $true
            Write-Host "[+] Downloaded $ExePath" -ForegroundColor Green
        }
    } catch {
        # No GitHub Release published yet; fall through to direct binary / source build checks.
    }
}

if (-not $BinaryReady -and -not $Build) {
    try {
        Invoke-WebRequest -UseBasicParsing -Uri "$RepoRaw/Dumpers/CodexLibDumper.exe" -OutFile $ExePath
        if ((Get-Item $ExePath).Length -gt 0) {
            $BinaryReady = $true
            Write-Host "[+] Downloaded $ExePath" -ForegroundColor Green
        }
    } catch {
        if (Test-Path $ExePath) { Remove-Item -Force $ExePath }
    }
}

if (-not $BinaryReady) {
    $hasCargo = Get-Command cargo -ErrorAction SilentlyContinue
    $hasGit = Get-Command git -ErrorAction SilentlyContinue
    if ($hasCargo -and $hasGit) {
        Write-Host "[*] Building CodexLibDumper.exe from source via Cargo..." -ForegroundColor Yellow
        $SrcDir = Join-Path $InstallDir "src_repo"
        if (Test-Path $SrcDir) { Remove-Item -Recurse -Force $SrcDir }
        git clone --depth 1 $RepoGit $SrcDir
        if ($LASTEXITCODE -ne 0) { throw "git clone failed." }
        $manifest = Join-Path $SrcDir "Cargo.toml"
        $targetDir = Join-Path $InstallDir "cargo_target"
        $env:CARGO_TARGET_DIR = $targetDir
        cargo build --release --locked --manifest-path $manifest
        if ($LASTEXITCODE -ne 0) { throw "cargo build failed." }
        Copy-Item -Force (Join-Path $targetDir "release\CodexLibDumper.exe") $ExePath
        Remove-Item -Recurse -Force $SrcDir, $targetDir
        $BinaryReady = $true
        Write-Host "[+] Built $ExePath" -ForegroundColor Green
    } else {
        Write-Warning "No prebuilt Windows .exe release was found and Rust (cargo) + git are not installed."
        Write-Host "Install Rust (winget install Rustlang.Rustup) + Git, then re-run:" -ForegroundColor Yellow
        Write-Host "  irm $RepoRaw/install.ps1 | iex"
    }
}

Set-Content -Encoding ASCII -Path (Join-Path $BinDir "codexlibdumper.cmd") -Value "@echo off`r`ncall `"$BatPath`" %*"
Set-Content -Encoding ASCII -Path (Join-Path $BinDir "CodexLibDumper.cmd") -Value "@echo off`r`n`"$ExePath`" %*"

$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
$parts = @()
if ($userPath) { $parts = $userPath -split ";" | Where-Object { $_ -ne "" } }
if ($parts -notcontains $BinDir) {
    $newPath = (@($parts + $BinDir) -join ";")
    [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
    if ($env:Path -notlike "*$BinDir*") { $env:Path = "$BinDir;$env:Path" }
    Write-Host "[+] Added $BinDir to User PATH." -ForegroundColor Green
}

Write-Host "[+] Installed commands: codexlibdumper (Auto.bat UI) and CodexLibDumper (direct CLI)" -ForegroundColor Green

if ($Run -or $env:CODEX_RUN -eq "1") {
    if ($BinaryReady) {
        & $BatPath
    } else {
        throw "Cannot run Auto.bat yet because CodexLibDumper.exe could not be downloaded or built."
    }
} else {
    Write-Host ""
    Write-Host "Run anytime (open a new terminal if PATH was just added):"
    Write-Host "  codexlibdumper" -ForegroundColor White
}
