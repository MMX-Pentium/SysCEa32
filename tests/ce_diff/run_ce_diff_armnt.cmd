@echo off
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0run_ce_diff_armnt.ps1" %*
exit /b %ERRORLEVEL%
