#!/bin/bash
# ════════════════════════════════════════════════
#  SnortIDS Advanced SOC Dashboard — Startup Script
# ════════════════════════════════════════════════
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

echo ""
echo "  ┌──────────────────────────────────────────┐"
echo "  │   SnortIDS SOC Dashboard  v2.0           │"
echo "  │   Snort 3 · Flask-SocketIO · ML Engine   │"
echo "  └──────────────────────────────────────────┘"
echo ""

# ─── Python check ────────────────────────────
if ! command -v python3 &>/dev/null; then
  echo "[ERROR] python3 not found."
  exit 1
fi

# ─── Virtual environment ─────────────────────
if [ ! -d ".venv" ]; then
  echo "[*] Creating virtual environment..."
  python3 -m venv .venv
fi

source .venv/bin/activate
echo "[*] Virtual environment active"

# ─── Dependencies ────────────────────────────
echo "[*] Installing dependencies..."
pip install -q --upgrade pip
pip install -q -r backend/requirements.txt
echo "[*] Dependencies ready"

# ─── Ensure DB existence ─────────────────────
mkdir -p db
mkdir -p logs

# ─── Launch ──────────────────────────────────
export SNORT_LOG="${SNORT_LOG:-/var/log/snort/alert_json.txt}"
export SNORT_RULES="${SNORT_RULES:-$(pwd)/rules/local.rules}"
export PYTHONPATH=$(pwd)/backend

echo "[*] Dashboard → http://0.0.0.0:5000"
echo "[*] NOTE: To test UI without Snort, open a new terminal and run: python3 attack_simulation.py"
echo ""

cd backend
python3 app.py
