@echo off
cd /d "%~dp0"
where pwsh >nul 2>nul && (pwsh -NoProfile -ExecutionPolicy Bypass -File ".\set-password.ps1") || (powershell -NoProfile -ExecutionPolicy Bypass -File ".\set-password.ps1")
pause
