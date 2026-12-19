@echo off
cd /d "%~dp0"

taskkill /F /IM deattack.exe >nul 2>&1

go mod tidy
go build -o deattack.exe .

if errorlevel 1 (
    echo BUILD FAILED
    pause
    exit /b 1
)

echo BUILD OK, starting...
deattack.exe
pause