@echo off
cd /d "%~dp0"
where py >nul 2>&1
if not errorlevel 1 (
    py -3 "%~dp0ics_mapper.py"
) else (
    python "%~dp0ics_mapper.py"
)
if errorlevel 1 pause
