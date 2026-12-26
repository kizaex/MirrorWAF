@echo off
chcp 65001 >nul
cd /d "%~dp0"
if not exist "orchestrator.py" (
    echo orchestrator.py не найден рядом со скриптом
    pause
    exit /b 1
)
if exist ".venv\Scripts\python.exe" (
    ".venv\Scripts\python.exe" orchestrator.py %*
) else (
    uv run python orchestrator.py %*
)
pause
