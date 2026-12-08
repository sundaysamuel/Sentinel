@echo off
cd /d "%~dp0"
title Cyber Suite
echo Starting Cyber Suite on http://localhost:8090/
echo (first run prints your login password once - write it down)
echo.
start "" /min cmd /c "timeout /t 3 >nul & start http://localhost:8090/"
where pwsh >nul 2>nul && (pwsh -NoProfile -ExecutionPolicy Bypass -File ".\backend\server.ps1") || (powershell -NoProfile -ExecutionPolicy Bypass -File ".\backend\server.ps1")
echo.
echo Cyber Suite stopped.
pause
