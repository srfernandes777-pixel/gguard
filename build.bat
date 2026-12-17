@echo off
setlocal
cd /d "%~dp0"

:prepare_build_directory
if not exist "build" (
    mkdir "build"
    if errorlevel 1 goto :failed
)

:choose_temp
set "BUILD_TEMP=%CD%\build\temp-%RANDOM%-%RANDOM%"
if exist "%BUILD_TEMP%" goto :choose_temp
mkdir "%BUILD_TEMP%" >nul 2>nul
if errorlevel 1 goto :failed
set "TEMP=%BUILD_TEMP%"
set "TMP=%BUILD_TEMP%"
set "PYINSTALLER_CONFIG_DIR=%BUILD_TEMP%\pyinstaller-config"

if not exist ".venv\Scripts\python.exe" (
    where py >nul 2>nul
    if errorlevel 1 (
        python -m venv .venv
    ) else (
        py -3 -m venv .venv
    )
    if errorlevel 1 (
        echo Failed to create the Python virtual environment.
        goto :failed
    )
)

set "PYTHON=.venv\Scripts\python.exe"
%PYTHON% -m pip install --no-cache-dir -c constraints.txt -e ".[packaging]"
if errorlevel 1 (
    echo Failed to install GGUARD build dependencies.
    goto :failed
)

%PYTHON% tools\generate_windows_icon.py
if errorlevel 1 (
    echo Failed to generate the GGUARD Windows icon.
    goto :failed
)

for /f "usebackq delims=" %%v in (`%PYTHON% -c "import gguard; print(gguard.__version__)"`) do set "VERSION=%%v"
if not defined VERSION (
    echo Could not read the GGUARD version.
    goto :failed
)
%PYTHON% tools\windows_version_info.py "build\version_info.txt"
if errorlevel 1 (
    echo Failed to generate the executable version information.
    goto :failed
)

%PYTHON% -m PyInstaller --noconfirm --clean --onedir --windowed ^
    --name GGUARD ^
    --icon "%CD%\gguard\data\gguard-icon.ico" ^
    --version-file "%CD%\build\version_info.txt" ^
    --collect-data gguard ^
    --collect-submodules watchdog ^
    --specpath "build\pyinstaller" ^
    --workpath "build\pyinstaller" ^
    --distpath "dist" ^
    "gguard\desktop.py"
if errorlevel 1 (
    echo PyInstaller build failed.
    goto :failed
)

%PYTHON% tools\generate_windows_icon.py --verify-executable "dist\GGUARD\GGUARD.exe"
if errorlevel 1 (
    echo The GGUARD executable does not contain a valid GGUARD icon resource.
    goto :failed
)

if exist "dist\GGUARD.exe" (
    del /q "dist\GGUARD.exe"
    if exist "dist\GGUARD.exe" (
        echo Could not remove the obsolete one-file executable from dist.
        goto :failed
    )
)

echo Build complete: dist\GGUARD\GGUARD.exe

rem Versao portatil (zip da pasta inteira).
if exist "dist\GGUARD-%VERSION%-portatil.zip" del /q "dist\GGUARD-%VERSION%-portatil.zip"
powershell -NoProfile -Command "Compress-Archive -Path 'dist\GGUARD' -DestinationPath 'dist\GGUARD-%VERSION%-portatil.zip'"
if errorlevel 1 (
    echo Failed to create the portable zip.
    goto :failed
)

rem Instalador (precisa do Inno Setup 6: winget install JRSoftware.InnoSetup).
set "ISCC="
for /f "delims=" %%i in ('where iscc 2^>nul') do if not defined ISCC set "ISCC=%%i"
if not defined ISCC if exist "%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe" set "ISCC=%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe"
if not defined ISCC if exist "%ProgramFiles%\Inno Setup 6\ISCC.exe" set "ISCC=%ProgramFiles%\Inno Setup 6\ISCC.exe"
if not defined ISCC if exist "%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe" set "ISCC=%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe"
if not defined ISCC (
    echo.
    echo Inno Setup 6 not found: skipping the installer.
    echo Install it with: winget install JRSoftware.InnoSetup
    echo Portable build: dist\GGUARD-%VERSION%-portatil.zip
    goto :success
)
"%ISCC%" /Q /DAppVersion=%VERSION% "installer\gguard.iss"
if errorlevel 1 (
    echo Inno Setup failed to build the installer.
    goto :failed
)
echo Installer: dist\GGUARD-%VERSION%-instalador.exe
echo Portable:  dist\GGUARD-%VERSION%-portatil.zip
goto :success

:failed
if defined BUILD_TEMP if exist "%BUILD_TEMP%" rmdir /s /q "%BUILD_TEMP%"
endlocal
exit /b 1

:success
if defined BUILD_TEMP if exist "%BUILD_TEMP%" rmdir /s /q "%BUILD_TEMP%"
endlocal
exit /b 0
