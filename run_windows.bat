@echo off
setlocal
cd /d "%~dp0"

if exist ".venv\Scripts\python.exe" goto dependencies
where py >nul 2>nul
if errorlevel 1 goto use_python
py -3 -m venv .venv
if errorlevel 1 goto failed
goto dependencies

:use_python
where python >nul 2>nul
if errorlevel 1 goto no_python
python -m venv .venv
if errorlevel 1 goto failed

:dependencies
if exist ".venv\.diraei-ready" goto run_app
echo Installing Python dependencies. Internet is needed the first time.
".venv\Scripts\python.exe" -m pip install -r requirements.txt
if errorlevel 1 goto failed
echo ready>".venv\.diraei-ready"

:run_app
".venv\Scripts\python.exe" run.py %*
if errorlevel 1 goto failed
exit /b 0

:no_python
echo Python was not found. Install Python 3.10 or later from python.org.
echo Enable "Add python.exe to PATH" during installation, then try again.
pause
exit /b 1

:failed
echo.
echo Diraei could not start. Read the error above and README.md.
echo If port 8000 is busy, run: run_windows.bat --port 8001
pause
exit /b 1
