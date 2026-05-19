@echo off
if not "%~1"=="" goto run_args

echo =============================================
echo         WEB VULNERABILITY SCANNER CLI
echo =============================================
echo.

:: Ensure dependencies are installed automatically
echo [i] Checking and installing required dependencies...
pip install -r "%~dp0requirements.txt" -q

echo.
set /p "url=Enter Target URL (e.g., http://example.com): "
python "%~dp0scanner.py" -u "%url%"
echo.
echo Scan complete.
pause
goto :EOF

:run_args
python "%~dp0scanner.py" %*
pause
