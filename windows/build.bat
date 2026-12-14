@echo off
setlocal EnableExtensions EnableDelayedExpansion
rem ===========================================================================
rem  3P Compressor 18.48 - Windows build (run from this windows\ folder)
rem
rem  Double-click (or run "build.bat") to build two standalone programs into dist\:
rem      dist\KCP-Studio.exe   desktop app: Compress / Decompress, drag and drop, progress
rem      dist\p3cli.exe        command line tool (c / x / t / i, -z1 -z -f -z0 -m)
rem      dist\3P-Shell.exe     right-click menu helper: "Compress to 3P" / "Extract here (3P)"
rem                            (then run shell\install.bat to add it to Explorer)
rem  Both are statically linked: no DLLs or Visual C++ redistributable needed on the target PC.
rem
rem  Targets:  build.bat [deploy|cli|studio|shell|clean]      (deploy is the default)
rem
rem  Needs one of:  MSVC   (run from "x64 Native Tools Command Prompt for VS 2019/2022")
rem                 MinGW-w64 g++ (MSYS2 UCRT64 / winlibs) on PATH, GCC 9 or newer
rem ===========================================================================
cd /d "%~dp0"
set "TARGET=%~1"
if "%TARGET%"=="" set "TARGET=deploy"

rem clean: remove every build folder
if /i "%TARGET%"=="clean" (
    if exist bin rmdir /s /q bin
    if exist obj rmdir /s /q obj
    if exist dist rmdir /s /q dist
    echo Cleaned.
    exit /b 0
)
if not exist bin mkdir bin
if not exist obj mkdir obj

rem find a compiler: MSVC first, then MinGW g++
set "TOOLCHAIN="
where cl >nul 2>nul && set "TOOLCHAIN=msvc"
if not defined TOOLCHAIN ( where g++ >nul 2>nul && set "TOOLCHAIN=gcc" )
if not defined TOOLCHAIN (
    echo [ERROR] No C++ compiler found.
    echo         Open the "x64 Native Tools Command Prompt for VS" and run build.bat there,
    echo         or install MinGW-w64 ^(e.g. MSYS2 UCRT64 or winlibs^) and add its bin folder to PATH.
    pause
    exit /b 1
)
echo Using toolchain: %TOOLCHAIN%

rem common flags: C++17, static runtime, UTF-8 source, Unicode Win32 API, Windows 7 or newer
set "MSVC_FLAGS=/nologo /std:c++17 /O2 /EHsc /W3 /MT /utf-8 /DNOMINMAX /DUNICODE /D_UNICODE /D_WIN32_WINNT=0x0601 /I..\engine"
set "GCC_FLAGS=-std=c++17 -O2 -s -static -static-libgcc -static-libstdc++ -pthread -DNOMINMAX -DUNICODE -D_UNICODE -D_WIN32_WINNT=0x0601 -I..\engine"
rem Windows libraries the desktop app uses (drawing, dialogs, shell)
set "WINLIBS=gdiplus comdlg32 shell32 ole32 uuid gdi32 user32 advapi32 comctl32"
set "MSVC_LIBS="
set "GCC_LIBS="
for %%L in (%WINLIBS%) do (
    set "MSVC_LIBS=!MSVC_LIBS! %%L.lib"
    set "GCC_LIBS=!GCC_LIBS! -l%%L"
)
set "RC=0"

if /i "%TARGET%"=="deploy" ( call :studio & call :cli & call :shell & call :deploy & goto :done )
if /i "%TARGET%"=="cli"    ( call :cli & goto :done )
if /i "%TARGET%"=="studio" ( call :studio & goto :done )
if /i "%TARGET%"=="shell"  ( call :shell & goto :done )
echo Unknown target "%TARGET%". Use: deploy ^| cli ^| studio ^| shell ^| clean
exit /b 1

rem ---- desktop app
:studio
echo [KCP-Studio.exe] desktop app
if "%TOOLCHAIN%"=="msvc" (
    cl %MSVC_FLAGS% /Fo:obj\ /Fe:bin\KCP-Studio.exe gui\gui_studio.cpp /link /SUBSYSTEM:WINDOWS %MSVC_LIBS% || set "RC=1"
) else (
    g++ %GCC_FLAGS% -municode -mwindows gui\gui_studio.cpp -o bin\KCP-Studio.exe %GCC_LIBS% || set "RC=1"
)
exit /b 0

rem ---- command line tool
:cli
echo [p3cli.exe] command line
if "%TOOLCHAIN%"=="msvc" (
    cl %MSVC_FLAGS% /Fo:obj\ /Fe:bin\p3cli.exe ..\cli\p3cli.cpp || set "RC=1"
) else (
    g++ %GCC_FLAGS% ..\cli\p3cli.cpp -o bin\p3cli.exe || set "RC=1"
)
exit /b 0

rem ---- right-click menu helper (with the 3P icon from shell\p3shell.rc)
:shell
echo [3P-Shell.exe] Explorer right-click menu
if "%TOOLCHAIN%"=="msvc" (
    rc /nologo /fo obj\p3shell.res shell\p3shell.rc || set "RC=1"
    cl %MSVC_FLAGS% /Fo:obj\ /Fe:bin\3P-Shell.exe shell\p3shell.cpp obj\p3shell.res /link /SUBSYSTEM:WINDOWS comctl32.lib shell32.lib advapi32.lib ole32.lib user32.lib gdi32.lib || set "RC=1"
) else (
    windres shell\p3shell.rc -O coff -o obj\p3shell_res.o || set "RC=1"
    g++ %GCC_FLAGS% -municode -mwindows shell\p3shell.cpp obj\p3shell_res.o -o bin\3P-Shell.exe -lcomctl32 -lshell32 -ladvapi32 -lole32 -luser32 -lgdi32 || set "RC=1"
)
exit /b 0

rem ---- copy the programs to dist\
:deploy
if not "%RC%"=="0" exit /b 0
if not exist dist mkdir dist
copy /y bin\KCP-Studio.exe dist\KCP-Studio.exe >nul || set "RC=1"
copy /y bin\p3cli.exe dist\p3cli.exe >nul || set "RC=1"
copy /y bin\3P-Shell.exe dist\3P-Shell.exe >nul || set "RC=1"
if "%RC%"=="0" (
    echo.
    echo Deployed: %CD%\dist\KCP-Studio.exe
    echo           %CD%\dist\p3cli.exe
    echo           %CD%\dist\3P-Shell.exe   ^(run shell\install.bat to add 3P to the right-click menu^)
)
exit /b 0

:done
echo.
if "%RC%"=="0" ( echo Build finished OK. ) else ( echo Build finished WITH ERRORS - see the messages above. )
if not defined CI if /i "%TARGET%"=="deploy" if "%RC%"=="0" ( start "" explorer "%CD%\dist" )
rem keep the window open when started by double-click
if not defined CI ( echo %CMDCMDLINE% | find /i "%~0" >nul && pause )
endlocal & exit /b %RC%
