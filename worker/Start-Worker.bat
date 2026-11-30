@echo off
setlocal
cd /d "%~dp0"

where python >nul 2>&1
if %errorlevel%==0 (
  python worker.py
  goto :end
)

if exist "C:\Users\SAQIB\AppData\Local\Programs\Python\Python310\python.exe" (
  "C:\Users\SAQIB\AppData\Local\Programs\Python\Python310\python.exe" worker.py
  goto :end
)

echo Python 3 not found in PATH.
pause

:end
