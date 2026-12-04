@echo off
REM ============================================================================
REM  Builds Radar.exe. Run once (double-click). Takes about 2-4 minutes.
REM  Result: dist\Radar\Radar.exe  (keep the whole dist\Radar folder together)
REM ============================================================================
setlocal
cd /d "%~dp0"

where py >nul 2>nul && (set PY=py) || (set PY=python)

echo [1/4] Creating a clean build environment...
if exist .buildenv rmdir /s /q .buildenv
%PY% -m venv .buildenv || goto :fail
call .buildenv\Scripts\activate.bat

echo [2/4] Installing Radar and the packaging tools...
python -m pip install --upgrade pip >nul
pip install -r requirements.txt waitress pystray pillow tzdata pyinstaller || goto :fail

echo [3/4] Building Radar.exe...
if exist build rmdir /s /q build
if exist dist\Radar rmdir /s /q dist\Radar
pyinstaller --noconfirm radar.spec || goto :fail

echo [4/4] Done!
echo.
echo   Your app is in:  %cd%\dist\Radar\Radar.exe
echo   Tip: move the whole dist\Radar folder somewhere permanent (e.g. Documents\Radar),
echo        then right-click Radar.exe ^> Send to ^> Desktop (create shortcut).
echo.
explorer dist\Radar
pause
exit /b 0

:fail
echo.
echo   Build failed. Copy the red text above and send it to Claude.
pause
exit /b 1
