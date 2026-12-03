@echo off
setlocal
cd /d "%~dp0"
echo === Applying Antigravity Background Monitor Patch ===
python patch_safety_monitors.py apply
if errorlevel 1 (
    echo [ERROR] Failed. Make sure Python 3 is installed and Antigravity is installed in default path.
    pause
    exit /b 1
)
echo.
echo [OK] Patch applied. Please RESTART Antigravity completely to take effect.
pause
