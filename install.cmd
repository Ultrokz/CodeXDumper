@echo off
setlocal EnableExtensions DisableDelayedExpansion

if not defined CODEX_RAW_URL set "CODEX_RAW_URL=https://raw.githubusercontent.com/Ultrokz/CodexLibDumper/main"
if not defined CODEX_GIT_URL set "CODEX_GIT_URL=https://github.com/Ultrokz/CodexLibDumper.git"
if defined CODEX_HOME (
    set "INSTALL_DIR=%CODEX_HOME%"
) else (
    set "INSTALL_DIR=%LOCALAPPDATA%\CodexLibDumper"
)

set "DUMPERS_DIR=%INSTALL_DIR%\Dumpers"
set "BIN_DIR=%INSTALL_DIR%\bin"
set "EXE_PATH=%DUMPERS_DIR%\CodexLibDumper.exe"
set "BAT_PATH=%INSTALL_DIR%\Auto.bat"
set "RUN_AFTER=0"
set "FORCE_BUILD=0"

:parse_args
if "%~1"=="" goto :args_done
if /i "%~1"=="--run" set "RUN_AFTER=1" & shift & goto :parse_args
if /i "%~1"=="--build" set "FORCE_BUILD=1" & shift & goto :parse_args
if /i "%~1"=="-h" goto :show_help
if /i "%~1"=="--help" goto :show_help
shift
goto :parse_args

:show_help
echo CodexLibDumper Windows Installer
echo.
echo Usage:
echo   curl -fsSL %CODEX_RAW_URL%/install.cmd -o install.cmd ^&^& install.cmd ^&^& del install.cmd
echo   install.cmd [--run] [--build]
exit /b 0

:args_done
where curl.exe >nul 2>&1
if errorlevel 1 (
    echo [ERROR] curl.exe was not found on this Windows installation.
    exit /b 1
)

echo [*] Installing CodexLibDumper into "%INSTALL_DIR%"...
if not exist "%DUMPERS_DIR%" mkdir "%DUMPERS_DIR%"
if not exist "%BIN_DIR%" mkdir "%BIN_DIR%"

echo [*] Downloading Auto.bat launcher...
curl.exe -fsSL "%CODEX_RAW_URL%/Auto.bat" -o "%BAT_PATH%.tmp"
if errorlevel 1 (
    echo [ERROR] Failed to download Auto.bat from %CODEX_RAW_URL%
    del /q "%BAT_PATH%.tmp" >nul 2>&1
    exit /b 1
)
move /Y "%BAT_PATH%.tmp" "%BAT_PATH%" >nul

set "BINARY_READY=0"
if "%FORCE_BUILD%"=="1" goto :build_from_source

rem 1. Try latest GitHub Release asset matching CodexLibDumper*.exe
for /f "usebackq delims=" %%U in (`powershell -NoProfile -Command "try { $r = Invoke-RestMethod -UseBasicParsing -Uri 'https://api.github.com/repos/Ultrokz/CodexLibDumper/releases/latest' -Headers @{ Accept='application/vnd.github+json' }; $a = $r.assets | Where-Object { $_.name -match '^CodexLibDumper.*\.exe$' } | Select-Object -First 1; if ($a) { $a.browser_download_url } } catch {}" 2^>nul`) do (
    if not defined REL_URL set "REL_URL=%%U"
)
if defined REL_URL (
    echo [*] Downloading release binary...
    curl.exe -fsSL "%REL_URL%" -o "%EXE_PATH%.tmp"
    if not errorlevel 1 (
        move /Y "%EXE_PATH%.tmp" "%EXE_PATH%" >nul
        set "BINARY_READY=1"
        echo [+] Downloaded %EXE_PATH%
        goto :write_wrappers
    )
    del /q "%EXE_PATH%.tmp" >nul 2>&1
)

rem 2. Try raw Dumpers/CodexLibDumper.exe if committed on main
curl.exe -fsSL "%CODEX_RAW_URL%/Dumpers/CodexLibDumper.exe" -o "%EXE_PATH%.tmp" >nul 2>&1
if not errorlevel 1 (
    for %%F in ("%EXE_PATH%.tmp") do if %%~zF GTR 0 (
        move /Y "%EXE_PATH%.tmp" "%EXE_PATH%" >nul
        set "BINARY_READY=1"
        echo [+] Downloaded %EXE_PATH%
        goto :write_wrappers
    )
)
del /q "%EXE_PATH%.tmp" >nul 2>&1

:build_from_source
where cargo.exe >nul 2>&1
if errorlevel 1 goto :missing_compiler
where git.exe >nul 2>&1
if errorlevel 1 goto :missing_compiler

echo [*] Building CodexLibDumper.exe from source via Cargo...
set "SRC_DIR=%INSTALL_DIR%\src_repo"
set "TARGET_DIR=%INSTALL_DIR%\cargo_target"
if exist "%SRC_DIR%" rmdir /s /q "%SRC_DIR%"
git clone --depth 1 "%CODEX_GIT_URL%" "%SRC_DIR%"
if errorlevel 1 (
    echo [ERROR] git clone failed.
    exit /b 1
)
set "CARGO_TARGET_DIR=%TARGET_DIR%"
cargo build --release --locked --manifest-path "%SRC_DIR%\Cargo.toml"
if errorlevel 1 (
    echo [ERROR] cargo build failed.
    exit /b 1
)
copy /Y "%TARGET_DIR%\release\CodexLibDumper.exe" "%EXE_PATH%" >nul
rmdir /s /q "%SRC_DIR%" "%TARGET_DIR%" >nul 2>&1
set "BINARY_READY=1"
echo [+] Built %EXE_PATH%
goto :write_wrappers

:missing_compiler
echo [!] No prebuilt Windows release binary was found and Rust (cargo) + Git are not installed.
echo [!] Install Rust + Git, then re-run:
echo     winget install Rustlang.Rustup Git.Git
echo     curl -fsSL %CODEX_RAW_URL%/install.cmd -o install.cmd ^&^& install.cmd ^&^& del install.cmd

:write_wrappers
> "%BIN_DIR%\codexlibdumper.cmd" (
    echo @echo off
    echo call "%BAT_PATH%" %%*
)
> "%BIN_DIR%\CodexLibDumper.cmd" (
    echo @echo off
    echo "%EXE_PATH%" %%*
)

powershell -NoProfile -Command "$b='%BIN_DIR%'; $p=[Environment]::GetEnvironmentVariable('Path','User'); $arr=@(); if($p){$arr=$p -split ';'|Where-Object{$_ -ne ''}}; if($arr -notcontains $b){[Environment]::SetEnvironmentVariable('Path',(($arr+$b)-join ';'),'User'); Write-Host ('[+] Added '+$b+' to User PATH.')}"

echo [+] Installed wrappers:
echo     - %BIN_DIR%\codexlibdumper.cmd  (Interactive Auto.bat launcher)
echo     - %BIN_DIR%\CodexLibDumper.cmd  (Direct CLI binary)

if "%RUN_AFTER%"=="1" (
    if "%BINARY_READY%"=="1" (
        call "%BAT_PATH%"
        exit /b %ERRORLEVEL%
    )
    echo [ERROR] Cannot run Auto.bat because CodexLibDumper.exe is not built yet.
    exit /b 1
)

echo.
echo Open a new terminal and run:
echo   codexlibdumper
echo Or run immediately in this shell via:
echo   "%BIN_DIR%\codexlibdumper.cmd"
exit /b 0
