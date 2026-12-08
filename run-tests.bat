@echo off
cd /d "%~dp0"
where pwsh >nul 2>nul && (pwsh -NoProfile -ExecutionPolicy Bypass -File ".\tests\run-tests.ps1") || (powershell -NoProfile -ExecutionPolicy Bypass -File ".\tests\run-tests.ps1")
pause
