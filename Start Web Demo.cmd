@echo off
setlocal
set "DEMO_PYTHON="
if exist "%~dp0.venv-win\Scripts\python.exe" set "DEMO_PYTHON=%~dp0.venv-win\Scripts\python.exe"
if not defined DEMO_PYTHON if exist "%~dp0.venv\Scripts\python.exe" set "DEMO_PYTHON=%~dp0.venv\Scripts\python.exe"
if not defined DEMO_PYTHON if exist "%~dp0.tooling\cpython\tools\python.exe" set "DEMO_PYTHON=%~dp0.tooling\cpython\tools\python.exe"
if not defined DEMO_PYTHON set "DEMO_PYTHON=python"
"%DEMO_PYTHON%" -X utf8 "%~dp0run_web_demo.py" --open
if errorlevel 1 pause
