@echo off
REM Stage the PNS Connect v1.0 release folder + SHA-256 checksums + zip.
REM Prereq:  build_exe.bat   (needs dist\relay.exe and dist\PNS Connect.exe)
REM Output:  release\PNS-Connect-v1.0\  release\SHA256SUMS.txt  release\PNS-Connect-v1.0.zip
REM Secrets (relay.key, *.pem, config.json, pns_connect.log) are NEVER copied
REM (explicit copy list below) and the script aborts if any appear in staging.
setlocal
cd /d "%~dp0"
set STAGE=release\PNS-Connect-v1.0

for %%F in (relay.exe "PNS Connect.exe") do if not exist "dist\%%~F" (
    echo ERROR: dist\%%~F missing - run build_exe.bat first.
    exit /b 1
)
if not exist config.example.json (echo ERROR: config.example.json missing & exit /b 1)
if not exist DEPLOY.md (echo ERROR: DEPLOY.md missing & exit /b 1)

if exist release rmdir /s /q release
mkdir "%STAGE%\assets"

echo Staging binaries and docs...
copy /y dist\relay.exe  "%STAGE%\relay.exe"  >nul || exit /b 1
copy /y "dist\PNS Connect.exe" "%STAGE%\PNS Connect.exe" >nul || exit /b 1
copy /y config.example.json "%STAGE%\config.example.json" >nul || exit /b 1
copy /y README.md           "%STAGE%\README.md"           >nul || exit /b 1
copy /y DEPLOY.md           "%STAGE%\DEPLOY.md"           >nul || exit /b 1
copy /y assets\PNSConnect.png   "%STAGE%\assets\PNSConnect.png"   >nul || exit /b 1
copy /y assets\pns_connect.ico  "%STAGE%\assets\pns_connect.ico"  >nul || exit /b 1
if exist assets\release_banner.png copy /y assets\release_banner.png "%STAGE%\assets\release_banner.png" >nul

echo Verifying no secrets were staged...
for %%S in (relay.key relay.crt config.json pns_connect.log) do if exist "%STAGE%\%%S" (
    echo ERROR: %%S must not ship in the release folder!
    exit /b 1
)
for /r "%STAGE%" %%S in (*.pem) do (
    echo ERROR: PEM file must not ship: %%S
    exit /b 1
)

echo Computing SHA-256 checksums...
powershell -NoProfile -Command "$fs=@('relay.exe','PNS Connect.exe'); $lines=@(); foreach($f in $fs){ $lines += ((Get-FileHash ('%STAGE%\' + $f) -Algorithm SHA256).Hash.ToLower() + '  ' + $f) }; Set-Content -Path 'release\SHA256SUMS.txt' -Value $lines -Encoding ascii" || exit /b 1

echo Creating zip...
powershell -NoProfile -Command "Compress-Archive -Path '%STAGE%' -DestinationPath 'release\PNS-Connect-v1.0.zip' -Force" || exit /b 1

echo.
echo Release staged:
dir /b "%STAGE%"
echo assets:
dir /b "%STAGE%\assets"
echo.
type release\SHA256SUMS.txt
echo.
echo Done: release\PNS-Connect-v1.0.zip  (verify with: certutil -hashfile "release\PNS-Connect-v1.0\PNS Connect.exe" SHA256)
endlocal
