#!/bin/bash
set -e
cd "$(dirname "$0")"
echo "=== Reverting Antigravity Background Monitor Patch (macOS) ==="
python3 patch_safety_monitors_macos.py revert
echo ""
echo "[OK] Reverted to backup. Please QUIT (Cmd+Q) and RESTART Antigravity."
read -p "Press Enter to close..."
