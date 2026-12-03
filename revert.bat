@echo off
setlocal
cd /d "%~dp0"
echo === Reverting Antigravity Background Monitor Patch ===
python patch_safety_monitors.py revert
if errorlevel 1 (
    echo [ERROR] Revert failed.
    pause
    exit /b 1
)
echo.
echo [OK] Reverted to backup. Please RESTART Antigravity.
pause
