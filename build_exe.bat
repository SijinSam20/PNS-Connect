@echo off
REM Build PNS Connect v1.0 executables into dist\
REM Prereq:  pip install -r requirements.txt pyinstaller
REM Icon:    assets\pns_connect.ico (regenerate with the one-liner in README.md)
setlocal
cd /d "%~dp0"
if exist dist rmdir /s /q dist
if exist build rmdir /s /q build
pyinstaller --onefile --windowed --clean --icon assets\pns_connect.ico --add-data "assets;assets" --name "PNS Connect" --hidden-import mss --hidden-import sounddevice app.py
pyinstaller --onefile --clean --icon assets\pns_connect.ico --add-data "assets;assets" --name relay relay.py
echo.
echo Built: dist\"PNS Connect.exe" (unified app)  dist\relay.exe
echo Note: ship config.json next to the exes (see config.example.json).
endlocal
