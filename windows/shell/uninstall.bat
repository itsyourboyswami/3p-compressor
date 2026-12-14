@echo off
rem Removes 3P from the right-click menu and deletes the installed programs (current user).
setlocal
set "DEST=%LOCALAPPDATA%\Programs\3P"
if exist "%DEST%\3P-Shell.exe" "%DEST%\3P-Shell.exe" /uninstall
rem the folder may still be in use for a moment after the menu closes; retry once
if exist "%DEST%" rmdir /s /q "%DEST%" 2>nul
if exist "%DEST%" ( timeout /t 2 >nul & rmdir /s /q "%DEST%" 2>nul )
echo 3P was removed.
endlocal
