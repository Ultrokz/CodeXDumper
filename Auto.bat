@echo off
setlocal EnableExtensions DisableDelayedExpansion

set "SCRIPT_DIR=%~dp0"
set "APP_VERSION=v2.0"

rem Enable Virtual Terminal ANSI escape sequences on Windows 10/11 when interactive
set "USE_ANSI=0"
if exist "%SystemRoot%\System32\reg.exe" (
    reg query "HKCU\Console" /v VirtualTerminalLevel >nul 2>&1
    if not errorlevel 1 set "USE_ANSI=1"
)
if defined WT_SESSION set "USE_ANSI=1"
if defined ANSICON set "USE_ANSI=1"

set "ESC="
if "%USE_ANSI%"=="1" (
    for /f %%E in ('echo prompt $E^| cmd') do set "ESC=%%E"
)
if defined ESC (
    set "RESET=%ESC%[0m"
    set "DIM=%ESC%[2m"
    set "RED=%ESC%[1;31m"
    set "GREEN=%ESC%[1;32m"
    set "YELLOW=%ESC%[1;33m"
    set "BLUE=%ESC%[1;34m"
    set "MAGENTA=%ESC%[1;35m"
    set "CYAN=%ESC%[1;36m"
    set "WHITE=%ESC%[1;37m"
    set "GRAY=%ESC%[0;37m"
) else (
    set "RESET="
    set "DIM="
    set "RED="
    set "GREEN="
    set "YELLOW="
    set "BLUE="
    set "MAGENTA="
    set "CYAN="
    set "WHITE="
    set "GRAY="
)

if not defined DUMP_ROOT set "DUMP_ROOT=%SCRIPT_DIR%Il2CppDump"
if not "%~3"=="" set "DUMP_ROOT=%~3"

rem Locate native Windows dumper executable
set "DUMPER="
if exist "%SCRIPT_DIR%Dumpers\CodeXDumper.exe" set "DUMPER=%SCRIPT_DIR%Dumpers\CodeXDumper.exe"
if not defined DUMPER if exist "%SCRIPT_DIR%CodeXDumper.exe" set "DUMPER=%SCRIPT_DIR%CodeXDumper.exe"
if not defined DUMPER if exist "%SCRIPT_DIR%Dumpers\CodeXDumper-windows-x86_64.exe" set "DUMPER=%SCRIPT_DIR%Dumpers\CodeXDumper-windows-x86_64.exe"
if not defined DUMPER (
    for /f "delims=" %%F in ('where CodeXDumper.exe 2^>nul') do if not defined DUMPER set "DUMPER=%%F"
)

call :print_header
if not defined DUMPER (
    echo   %RED%[ERROR]%RESET% CodeXDumper.exe not found.
    echo   %YELLOW%[!]%RESET% Place CodeXDumper.exe inside "%SCRIPT_DIR%Dumpers\" or build from source:
    echo       cargo build --release --manifest-path "%SCRIPT_DIR%Cargo.toml"
    echo       copy "%SCRIPT_DIR%target\release\CodeXDumper.exe" "%SCRIPT_DIR%Dumpers\CodeXDumper.exe"
    exit /b 1
)

for %%I in ("%DUMPER%") do set "DUMPER_NAME=%%~nxI" & set "DUMPER_SIZE=%%~zI"
echo   %GREEN%[+]%RESET% Engine ready (%WHITE%%DUMPER_NAME%%RESET%, %DUMPER_SIZE% bytes)

rem ==========================================
rem        STEP 1: TARGET ARCHITECTURE
rem ==========================================
echo.
echo   %BLUE%[1/5]%RESET% %WHITE%TARGET ARCHITECTURE%RESET%
echo   ----------------------------------------------------------------
set "TARGET_ARCH=auto"
if not "%~5"=="" (
    call :normalize_arch "%~5"
    if errorlevel 1 (
        echo   %RED%[ERROR]%RESET% Unsupported architecture '%~5'. Choose: auto, arm64, arm32, x86_64, x86
        exit /b 1
    )
    goto :arch_ready
)
if not "%~1"=="" goto :arch_ready
if not "%~2"=="" goto :arch_ready

echo   %CYAN%[0]%RESET% %WHITE%Auto-Detect%RESET%   %DIM%(read from target ELF header)%RESET%
echo   %CYAN%[1]%RESET% %WHITE%arm64%RESET%         %DIM%(aarch64 / arm64-v8a)%RESET%
echo   %CYAN%[2]%RESET% %WHITE%arm32%RESET%         %DIM%(armeabi-v7a / arm)%RESET%
echo   %CYAN%[3]%RESET% %WHITE%x86_64%RESET%        %DIM%(amd64 / x64 emulator)%RESET%
echo   %CYAN%[4]%RESET% %WHITE%x86%RESET%           %DIM%(i386 / i686 emulator)%RESET%
echo   %RED%[5]%RESET% %WHITE%Exit%RESET%          %DIM%(quit CodeX Dumper)%RESET%
echo.

:ask_arch
set "RAW_ARCH="
set /p "RAW_ARCH=  Choose Arch [0-5 | exit, ENTER=Auto]: "
if "%RAW_ARCH%"=="5" goto :do_exit
if /i "%RAW_ARCH%"=="q" goto :do_exit
if /i "%RAW_ARCH%"=="quit" goto :do_exit
if /i "%RAW_ARCH%"=="exit" goto :do_exit
call :normalize_arch "%RAW_ARCH%"
if errorlevel 1 (
    echo   %RED%[ERROR]%RESET% Invalid choice. Enter 0-4, arch name, or 5/exit.
    goto :ask_arch
)

:arch_ready
call :arch_label "%TARGET_ARCH%"
echo   %GREEN%[+]%RESET% Arch selected: %WHITE%%TARGET_ARCH_LABEL%%RESET%

rem ==========================================
rem        STEP 2: METADATA / DWARF REF
rem ==========================================
echo.
echo   %BLUE%[2/5]%RESET% %WHITE%METADATA / DWARF (OPTIONAL)%RESET%
echo   ----------------------------------------------------------------
set "METADATA_FILE="
if not "%~1"=="" (
    call :parse_optional_meta "%~1"
    if errorlevel 1 exit /b 1
    goto :meta_done
)
if not "%~2"=="" goto :meta_done

set "RAW_META="
set /p "RAW_META=  Metadata / DWARF [ENTER = ignore | path | exit]: "
if /i "%RAW_META%"=="q" goto :do_exit
if /i "%RAW_META%"=="quit" goto :do_exit
if /i "%RAW_META%"=="exit" goto :do_exit
if defined RAW_META (
    call :parse_optional_meta "%RAW_META%"
    if errorlevel 1 exit /b 1
)

:meta_done
if defined METADATA_FILE (
    for %%I in ("%METADATA_FILE%") do set "META_NAME=%%~nxI" & set "META_SIZE=%%~zI"
    echo   %GREEN%[+]%RESET% Reference: %WHITE%%META_NAME%%RESET% (%META_SIZE% bytes)
) else (
    echo   %YELLOW%[!]%RESET% Metadata / DWARF ignored (Metadata-Free Native Mode)
)

rem ==========================================
rem         STEP 3: MAIN TARGET LIBRARY
rem ==========================================
echo.
echo   %BLUE%[3/5]%RESET% %WHITE%TARGET LIBRARY (.SO)%RESET%
echo   ----------------------------------------------------------------
set "LIB_PATH="
if not "%~2"=="" (
    call :strip_quotes LIB_PATH "%~2"
    goto :validate_lib
)

:ask_lib
set "RAW_LIB="
set /p "RAW_LIB=  Main Library (.so path | exit): "
if /i "%RAW_LIB%"=="q" goto :do_exit
if /i "%RAW_LIB%"=="quit" goto :do_exit
if /i "%RAW_LIB%"=="exit" goto :do_exit
if not defined RAW_LIB (
    echo   %RED%[ERROR]%RESET% Library path cannot be empty.
    goto :ask_lib
)
call :strip_quotes LIB_PATH "%RAW_LIB%"

:validate_lib
if not exist "%LIB_PATH%" (
    echo   %RED%[ERROR]%RESET% Library not found: %LIB_PATH%
    if not "%~2"=="" exit /b 1
    goto :ask_lib
)
if exist "%LIB_PATH%\" (
    echo   %RED%[ERROR]%RESET% Expected a file, got a directory: %LIB_PATH%
    if not "%~2"=="" exit /b 1
    goto :ask_lib
)
for %%I in ("%LIB_PATH%") do set "LIB_NAME=%%~nxI" & set "LIB_SIZE=%%~zI"
echo   %GREEN%[+]%RESET% Target: %WHITE%%LIB_NAME%%RESET% (%LIB_SIZE% bytes)

rem ==========================================
rem           STEP 4: BASE ADDRESS
rem ==========================================
echo.
echo   %BLUE%[4/5]%RESET% %WHITE%BASE ADDRESS%RESET%
echo   ----------------------------------------------------------------
set "START_ADDRESS="
if not "%~4"=="" (
    call :normalize_hex "%~4"
    if errorlevel 1 (
        echo   %RED%[ERROR]%RESET% Invalid base address '%~4'
        exit /b 1
    )
    goto :base_ready
)
if not "%~1"=="" goto :base_check_prefix
if not "%~2"=="" goto :base_check_prefix

set "RAW_BASE="
set /p "RAW_BASE=  Base VA [ENTER=auto | hex | exit]: "
if /i "%RAW_BASE%"=="q" goto :do_exit
if /i "%RAW_BASE%"=="quit" goto :do_exit
if /i "%RAW_BASE%"=="exit" goto :do_exit
if defined RAW_BASE (
    call :normalize_hex "%RAW_BASE%"
    if errorlevel 1 (
        echo   %RED%[ERROR]%RESET% Invalid hex base address '%RAW_BASE%', falling back to Auto-Detect
        set "START_ADDRESS="
    )
)

:base_check_prefix
if not defined START_ADDRESS call :extract_hex_prefix "%LIB_NAME%"

:base_ready
if defined START_ADDRESS (
    echo   %GREEN%[+]%RESET% Base VA: %CYAN%0x%START_ADDRESS%%RESET%
) else (
    echo   %BLUE%[*]%RESET% Base VA: Auto-Detect
)

rem ==========================================
rem           STEP 5: OUTPUT FOLDER
rem ==========================================
echo.
echo   %BLUE%[5/5]%RESET% %WHITE%OUTPUT FOLDER%RESET%
echo   ----------------------------------------------------------------
if not exist "%DUMP_ROOT%" mkdir "%DUMP_ROOT%" >nul 2>&1
if not exist "%DUMP_ROOT%" (
    echo   %RED%[ERROR]%RESET% Cannot create dump root: %DUMP_ROOT%
    exit /b 1
)

set /a "DUMP_INDEX=0"
:find_dump_dir
if exist "%DUMP_ROOT%\Dump%DUMP_INDEX%" (
    set /a "DUMP_INDEX+=1"
    goto :find_dump_dir
)
set "OUT_DIR=%DUMP_ROOT%\Dump%DUMP_INDEX%"
mkdir "%OUT_DIR%" >nul 2>&1
if not exist "%OUT_DIR%" (
    echo   %RED%[ERROR]%RESET% Failed to create output workspace: %OUT_DIR%
    exit /b 1
)
set "LOG_FILE=%OUT_DIR%\dump_log.txt"
echo   %GREEN%[+]%RESET% Workspace: %WHITE%Dump%DUMP_INDEX%%RESET% (%OUT_DIR%)

set "MODE_LABEL=Metadata-Free Native ELF Analysis"
if defined METADATA_FILE (
    if /i "%META_NAME:~-4%"==".dat" (
        set "MODE_LABEL=IL2CPP Metadata + Binary"
    ) else (
        set "MODE_LABEL=DWARF Reference ELF -> Target"
    )
)

echo.
echo   ================================================================
echo   LAUNCH CONFIGURATION
echo   ----------------------------------------------------------------
echo   Arch   : %TARGET_ARCH_LABEL%
echo   Mode   : %MODE_LABEL%
if defined METADATA_FILE (
    echo   Meta   : %META_NAME% (%META_SIZE% bytes)
) else (
    echo   Meta   : Ignored (Metadata-Free Mode)
)
echo   Lib    : %LIB_NAME% (%LIB_SIZE% bytes)
if defined START_ADDRESS (
    echo   Base   : 0x%START_ADDRESS%
) else (
    echo   Base   : Auto-Detect
)
echo   Output : %OUT_DIR%
echo   Log    : %LOG_FILE%
echo   ================================================================
echo.
echo   %BLUE%[*]%RESET% Executing %WHITE%%DUMPER_NAME%%RESET%...
echo   ----------------------------------------------------------------

set "ARCH_ARGS="
if /i not "%TARGET_ARCH%"=="auto" set "ARCH_ARGS=--arch %TARGET_ARCH%"

set "BASE_ARGS="
if defined START_ADDRESS set "BASE_ARGS=--base 0x%START_ADDRESS%"

if defined METADATA_FILE (
    "%DUMPER%" "%METADATA_FILE%" "%LIB_PATH%" --out "%OUT_DIR%" %ARCH_ARGS% %BASE_ARGS% > "%LOG_FILE%" 2>&1
) else (
    "%DUMPER%" --no-meta "%LIB_PATH%" --out "%OUT_DIR%" %ARCH_ARGS% %BASE_ARGS% > "%LOG_FILE%" 2>&1
)
set "DUMP_EXIT=%ERRORLEVEL%"

if exist "%LOG_FILE%" type "%LOG_FILE%"
echo.

if not "%DUMP_EXIT%"=="0" (
    echo   %RED%[ERROR]%RESET% %DUMPER_NAME% exited with code %DUMP_EXIT%.
    echo   Log: %LOG_FILE%
    exit /b %DUMP_EXIT%
)

echo   ================================================================
echo   %GREEN%[+]%RESET% DUMP COMPLETED
echo   ----------------------------------------------------------------
for %%A in (dump.cs il2cpp.h script.json stringliteral.json dump_log.txt) do (
    if exist "%OUT_DIR%\%%A" (
        for %%F in ("%OUT_DIR%\%%A") do echo   [+] %%A (%%~zF bytes)
    )
)
if exist "%OUT_DIR%\DummyDll\" echo   [+] DummyDll\ (Managed Stubs)
echo   Saved  : %OUT_DIR%
echo   ================================================================
exit /b 0

:do_exit
echo   %YELLOW%[!]%RESET% Exiting CodeX Dumper.
exit /b 0

rem ==========================================
rem              SUBROUTINES
rem ==========================================
:print_header
echo.
echo   ================================================================
echo   CodeX DUMPER %APP_VERSION% (Windows) - @CodeXOIX
echo   IL2CPP Metadata - DWARF - Native ELF32/ELF64
echo   ----------------------------------------------------------------
echo   Host   : Windows (%PROCESSOR_ARCHITECTURE%)
echo   Engine : CodeXDumper.exe
echo   OutDir : %DUMP_ROOT%
echo   ================================================================
exit /b 0

:strip_quotes
set "_sq_val=%~2"
set "%~1=%_sq_val:"=%"
exit /b 0

:normalize_arch
set "_a=%~1"
set "_a=%_a: =%"
if "%_a%"=="" set "TARGET_ARCH=auto" & exit /b 0
if /i "%_a%"=="0" set "TARGET_ARCH=auto" & exit /b 0
if /i "%_a%"=="auto" set "TARGET_ARCH=auto" & exit /b 0
if /i "%_a%"=="1" set "TARGET_ARCH=arm64" & exit /b 0
if /i "%_a%"=="arm64" set "TARGET_ARCH=arm64" & exit /b 0
if /i "%_a%"=="aarch64" set "TARGET_ARCH=arm64" & exit /b 0
if /i "%_a%"=="arm64-v8a" set "TARGET_ARCH=arm64" & exit /b 0
if /i "%_a%"=="arm64v8a" set "TARGET_ARCH=arm64" & exit /b 0
if /i "%_a%"=="v8a" set "TARGET_ARCH=arm64" & exit /b 0
if /i "%_a%"=="2" set "TARGET_ARCH=arm32" & exit /b 0
if /i "%_a%"=="arm32" set "TARGET_ARCH=arm32" & exit /b 0
if /i "%_a%"=="arm" set "TARGET_ARCH=arm32" & exit /b 0
if /i "%_a%"=="armeabi-v7a" set "TARGET_ARCH=arm32" & exit /b 0
if /i "%_a%"=="armeabi" set "TARGET_ARCH=arm32" & exit /b 0
if /i "%_a%"=="armv7" set "TARGET_ARCH=arm32" & exit /b 0
if /i "%_a%"=="v7a" set "TARGET_ARCH=arm32" & exit /b 0
if /i "%_a%"=="3" set "TARGET_ARCH=x86_64" & exit /b 0
if /i "%_a%"=="x86_64" set "TARGET_ARCH=x86_64" & exit /b 0
if /i "%_a%"=="x64" set "TARGET_ARCH=x86_64" & exit /b 0
if /i "%_a%"=="amd64" set "TARGET_ARCH=x86_64" & exit /b 0
if /i "%_a%"=="x86-64" set "TARGET_ARCH=x86_64" & exit /b 0
if /i "%_a%"=="4" set "TARGET_ARCH=x86" & exit /b 0
if /i "%_a%"=="x86" set "TARGET_ARCH=x86" & exit /b 0
if /i "%_a%"=="i386" set "TARGET_ARCH=x86" & exit /b 0
if /i "%_a%"=="i686" set "TARGET_ARCH=x86" & exit /b 0
if /i "%_a%"=="ia32" set "TARGET_ARCH=x86" & exit /b 0
exit /b 1

:arch_label
if /i "%~1"=="auto" set "TARGET_ARCH_LABEL=Auto-Detect (Any ELF Arch)" & exit /b 0
if /i "%~1"=="arm64" set "TARGET_ARCH_LABEL=ARM64 (aarch64)" & exit /b 0
if /i "%~1"=="arm32" set "TARGET_ARCH_LABEL=ARM32 (armeabi-v7a)" & exit /b 0
if /i "%~1"=="x86_64" set "TARGET_ARCH_LABEL=x86_64 (amd64)" & exit /b 0
if /i "%~1"=="x86" set "TARGET_ARCH_LABEL=x86 (i686 / i386)" & exit /b 0
set "TARGET_ARCH_LABEL=%~1"
exit /b 0

:parse_optional_meta
call :strip_quotes _m "%~1"
if "%_m%"=="" set "METADATA_FILE=" & exit /b 0
if "%_m%"=="-" set "METADATA_FILE=" & exit /b 0
if /i "%_m%"=="none" set "METADATA_FILE=" & exit /b 0
if /i "%_m%"=="skip" set "METADATA_FILE=" & exit /b 0
if "%_m%"=="0" set "METADATA_FILE=" & exit /b 0
if not exist "%_m%" (
    echo   %RED%[ERROR]%RESET% Metadata reference not found: %_m%
    exit /b 1
)
if exist "%_m%\" (
    echo   %RED%[ERROR]%RESET% Expected a file, got a directory: %_m%
    exit /b 1
)
set "METADATA_FILE=%_m%"
exit /b 0

:normalize_hex
set "_h=%~1"
set "_h=%_h: =%"
if "%_h%"=="" set "START_ADDRESS=" & exit /b 0
if /i "%_h%"=="auto" set "START_ADDRESS=" & exit /b 0
if /i "%_h:~0,2%"=="0x" set "_h=%_h:~2%"
if not defined _h exit /b 1
call :is_hex "%_h%"
if errorlevel 1 exit /b 1
set "START_ADDRESS=%_h%"
exit /b 0

:is_hex
set "_chk=%~1"
if not defined _chk exit /b 1
for %%C in (0 1 2 3 4 5 6 7 8 9 a b c d e f A B C D E F) do call set "_chk=%%_chk:%%C=%%"
if defined _chk exit /b 1
exit /b 0

:extract_hex_prefix
set "_fn=%~1"
for /f "tokens=1 delims=_" %%P in ("%_fn%") do set "_pref=%%P"
if not defined _pref exit /b 0
if "%_pref%"=="%_fn%" exit /b 0
if "%_pref:~5,1%"=="" exit /b 0
call :is_hex "%_pref%"
if not errorlevel 1 set "START_ADDRESS=%_pref%"
exit /b 0
