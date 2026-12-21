@echo off
rem Runs D2RLauncher.ps1 with the execution policy bypassed for this process only (system setting unchanged).
start "" powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "%~dp0D2RLauncher.ps1" %*
