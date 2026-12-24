@echo off
setlocal
cd /d "%~dp0" || exit /b 1
if exist ".venv\Scripts\python.exe" goto install
py -3 -m venv ".venv" 2>nul
if exist ".venv\Scripts\python.exe" goto install
python -m venv ".venv" 2>nul
if exist ".venv\Scripts\python.exe" goto install
set "runtime=%USERPROFILE%\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe"
if exist "%runtime%" "%runtime%" -m venv ".venv"
:install
set "python=%CD%\.venv\Scripts\python.exe"
"%python%" -c "import sys;sys.exit(sys.version_info < (3,12))" || (echo Python 3.12+ required & exit /b 1)
"%python%" -m pip install --disable-pip-version-check -r "backend\requirements.txt" || exit /b 1
"%python%" -m pip check || exit /b 1
"%python%" "launch.py" setup
exit /b %errorlevel%
