#!/usr/bin/env bash
# ==============================================================================
# MailFlow Fleet Command — SME Admin Dashboard Runner
# Serves on port 8500, loopback only. Not reachable from other devices.
# ==============================================================================

set -e

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PORT=8500

echo "=================================================================="
echo "  Starting MailFlow Fleet Command — SME Admin Dashboard"
echo "=================================================================="

# Check Python 3
if ! command -v python3 &> /dev/null; then
    echo "[-] Error: python3 is not installed or not in PATH."
    exit 1
fi

echo "[+] Serving Dashboard on port ${PORT}, bound to loopback"
echo "[+] Local Access:   http://localhost:${PORT}"
echo "[+] Reachable from: this machine only"
echo "[+] Press [Ctrl+C] to stop the server cleanly"
echo "=================================================================="

exec python3 "${DIR}/dashboard/server.py"
