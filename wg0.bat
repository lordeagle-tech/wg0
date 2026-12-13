@echo off
rem wg0 - Windows launcher. Usage: wg0 up client1.conf
setlocal
where python >nul 2>nul
if %errorlevel%==0 (
    python "%~dp0wg0.py" %*
    exit /b %errorlevel%
)
where py >nul 2>nul
if %errorlevel%==0 (
    py "%~dp0wg0.py" %*
    exit /b %errorlevel%
)
echo error: Python 3.10+ not found on PATH. Install it from https://www.python.org/downloads/ 1>&2
exit /b 1
