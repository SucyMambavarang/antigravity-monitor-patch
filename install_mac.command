#!/bin/bash
set -e
cd "$(dirname "$0")"
echo "=== Applying Antigravity Background Monitor Patch (macOS) ==="
python3 patch_safety_monitors_macos.py apply
echo ""
echo "[OK] Patch applied & ad-hoc signed. Please QUIT (Cmd+Q) and RESTART Antigravity."
read -p "Press Enter to close..."
