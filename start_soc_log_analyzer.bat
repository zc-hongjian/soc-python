@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"

where pythonw >nul 2>nul
if %errorlevel%==0 (
    start "" pythonw "%~dp0soc_log_analyzer_gui.pyw"
    exit /b 0
)

where python >nul 2>nul
if %errorlevel%==0 (
    start "" python "%~dp0soc_log_analyzer_gui.pyw"
    exit /b 0
)

echo 未找到 Python，请先安装 Python 3.10 或更高版本。
pause
