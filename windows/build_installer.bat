@echo off
setlocal enabledelayedexpansion
REM Run from the repo root: sentinel.py, LICENSE, README.md and the produced
REM dist\ all live there (the .nsi reads dist\ and LICENSE from ..).
cd /d "%~dp0.."

echo ==================================================
echo   Strix Sentinel  -  build .exe + setup wizard
echo ==================================================

echo [1/3] Installing PyInstaller (the app itself is standard-library only)...
python -m pip install pyinstaller
if errorlevel 1 goto :err

echo [2/3] Building the application (single-file, windowed GUI)...
pyinstaller --noconfirm --onefile --windowed --name "Strix Sentinel" --icon sentinel.ico --add-data "sentinel.ico;." --add-data "i18n;i18n" sentinel.py
if errorlevel 1 goto :err
if not exist "dist\Strix Sentinel.exe" (
  echo [ERROR] PyInstaller did not produce dist\Strix Sentinel.exe
  goto :err
)

echo [3/3] Building the setup wizard with NSIS...
where makensis >nul 2>&1
if errorlevel 1 (
  echo.
  echo [!] NSIS ^(makensis^) was not found on PATH.
  echo     Install NSIS from https://nsis.sourceforge.io and re-run this script,
  echo     or open windows\StrixSentinel.nsi in the NSIS UI and press Compile.
  echo.
  echo     The application itself is ready at: dist\Strix Sentinel.exe
  goto :end
)
REM Pass the ABSOLUTE .nsi path: NSIS resolves ${__FILEDIR__} from it, so a
REM relative path would double the script directory and break File/LicenseData.
makensis "%~dp0StrixSentinel.nsi"
if errorlevel 1 goto :err

echo.
echo Success. Setup wizard created:  windows\Strix-Sentinel-Setup.exe
goto :end

:err
echo.
echo Build failed. Review the messages above.
exit /b 1

:end
pause
