@echo off
cd /d "%~dp0"
where uv >nul 2>nul
if errorlevel 1 (
    echo Install uv or create a Python 3.12 venv at .venv, then install requirements.txt.
    pause
    exit /b 1
)
uv venv --python 3.12 .venv
if errorlevel 1 exit /b 1
uv pip install --python .venv\Scripts\python.exe -r requirements.txt
pause
