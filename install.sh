#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET_CONFIG="$HOME/.gemini/config"
TARGET_SCRIPTS="$TARGET_CONFIG/scripts"
ENV_FILE="$TARGET_SCRIPTS/.env"
HOOKS_FILE="$TARGET_CONFIG/hooks.json"

RECONFIGURE=0
for arg in "$@"; do
  case "$arg" in
    --reconfigure) RECONFIGURE=1 ;;
  esac
done

mkdir -p "$TARGET_SCRIPTS"
cp "$REPO_DIR/scripts/safety_gate.py" "$TARGET_SCRIPTS/safety_gate.py"
chmod +x "$TARGET_SCRIPTS/safety_gate.py"
echo "[1/3] Installed safety_gate.py -> $TARGET_SCRIPTS/safety_gate.py"

if [ ! -f "$ENV_FILE" ] || [ "$RECONFIGURE" -eq 1 ]; then
  read -r -p "API Base URL [https://api.openai.com/v1]: " BASE_URL
  BASE_URL="${BASE_URL:-https://api.openai.com/v1}"

  read -r -p "Reviewer Model [gpt-4o-mini]: " MODEL
  MODEL="${MODEL:-gpt-4o-mini}"

  if command -v zenity >/dev/null 2>&1 && { [ -n "${DISPLAY:-}" ] || [ -n "${WAYLAND_DISPLAY:-}" ]; }; then
    API_KEY="$(zenity --password \
      --title="Antigravity Safety Gate" \
      --text="Enter API Key for ${BASE_URL} (saved locally to ~/.gemini/config/scripts/.env)")" || {
      echo "Canceled."
      exit 1
    }
  else
    read -r -s -p "API Key (hidden input): " API_KEY
    echo ""
  fi

  if [ -z "$API_KEY" ]; then
    echo "Empty API key; aborted."
    exit 1
  fi

  umask 077
  cat > "$ENV_FILE" <<EOF
AGY_GUARD_API_KEY=${API_KEY}
AGY_GUARD_BASE_URL=${BASE_URL}
AGY_GUARD_MODEL=${MODEL}
AGY_GUARD_API_STYLE=chat
AGY_GUARD_TIMEOUT=8
AGY_GUARD_CACHE_SCOPE=conversation
EOF
  chmod 600 "$ENV_FILE"
  echo "[2/3] Saved local credentials -> $ENV_FILE (chmod 600)"
else
  echo "[2/3] Kept existing $ENV_FILE (pass --reconfigure to update)"
fi

# Safely merge into existing hooks.json instead of overwriting other hooks
python3 - "$REPO_DIR/hooks.json" "$HOOKS_FILE" << 'PYMERGE'
import json, shutil, sys
from pathlib import Path

src_path = Path(sys.argv[1])
dst_path = Path(sys.argv[2])
new_hooks = json.loads(src_path.read_text(encoding="utf-8"))

merged = {}
if dst_path.is_file():
    shutil.copy2(dst_path, dst_path.with_suffix(".json.bak"))
    try:
        loaded = json.loads(dst_path.read_text(encoding="utf-8"))
        if isinstance(loaded, dict):
            merged.update(loaded)
    except Exception:
        pass

merged.update(new_hooks)
dst_path.write_text(json.dumps(merged, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
PYMERGE

echo "[3/3] Merged hook into $HOOKS_FILE (backup saved to hooks.json.bak if existed)"
echo "Done! Start a new Antigravity conversation (App / IDE / CLI) to activate."
