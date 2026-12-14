@echo off
rem ===========================================================================
rem  Adds 3P to the Windows right-click menu (current user, no administrator rights).
rem    - copies 3P-Shell.exe, p3cli.exe and KCP-Studio.exe to %LOCALAPPDATA%\Programs\3P
rem    - registers "Compress to 3P" (files and folders) and "Extract here (3P)" (.3p / .3pa files)
rem  Run build.bat first, so the programs are in ..\dist.
rem ===========================================================================
setlocal
set "SRC=%~dp0..\dist"
set "DEST=%LOCALAPPDATA%\Programs\3P"
if not exist "%SRC%\3P-Shell.exe" (
    echo [ERROR] %SRC%\3P-Shell.exe not found. Run build.bat in the 3p-compressor folder first.
    pause & exit /b 1
)
if not exist "%DEST%" mkdir "%DEST%"
rem copy the programs (KCP-Studio is optional)
copy /y "%SRC%\3P-Shell.exe" "%DEST%\" >nul || ( echo [ERROR] cannot copy to %DEST% & pause & exit /b 1 )
copy /y "%SRC%\p3cli.exe" "%DEST%\" >nul
if exist "%SRC%\KCP-Studio.exe" copy /y "%SRC%\KCP-Studio.exe" "%DEST%\" >nul
rem the menu entries point at the installed copy, so the build folder can be deleted afterwards
"%DEST%\3P-Shell.exe" /install
echo Installed to %DEST%
endlocal
