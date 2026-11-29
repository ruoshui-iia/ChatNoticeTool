@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0.."
if exist "runtime\python.exe" (
  "runtime\python.exe" -B -X utf8 "tools\diagnose_qq_detail.py"
) else (
  python -B -X utf8 "tools\diagnose_qq_detail.py"
)
echo.
echo 诊断结果在 state\qq-detail.json，请把这个文件发回。
pause
