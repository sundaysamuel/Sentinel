@echo off
cd /d "%~dp0"
where pwsh >nul 2>nul && (pwsh -NoProfile -ExecutionPolicy Bypass -File set-key.ps1) || (powershell -NoProfile -ExecutionPolicy Bypass -File set-key.ps1)
pause
