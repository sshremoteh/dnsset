#!/usr/bin/env bash
set -euo pipefail

REPO_RAW="https://raw.githubusercontent.com/sshremoteh/dnsset/main"
FILES=("__init__.py" "dns_core.py" "tui.py" "cli.py")

is_termux() {
  [ -n "${TERMUX_VERSION:-}" ] || [[ "${PREFIX:-}" == *"com.termux"* ]]
}

usage() {
  cat << 'EOF'
dnsset installer (Linux & Termux)

Usage:
  ./install.sh              Install or update dnsset
  ./install.sh --uninstall  Remove dnsset
EOF
}

if [ "${1:-}" = "--help" ] || [ "${1:-}" = "-h" ]; then
  usage
  exit 0
fi

# Detect target paths
if is_termux; then
  PREFIX_DIR="${PREFIX:-/data/data/com.termux/files/usr}"
  BIN_DIR="$PREFIX_DIR/bin"
  LIB_DIR="$PREFIX_DIR/lib/dnsset"
  SUDO=""
  if ! command -v python3 >/dev/null 2>&1; then
    echo "[dnsset] Python3 not found. Installing python via pkg..."
    pkg install -y python
  fi
elif [ "$(id -u)" -eq 0 ]; then
  BIN_DIR="/usr/local/bin"
  LIB_DIR="/usr/local/lib/dnsset"
  SUDO=""
elif command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
  BIN_DIR="/usr/local/bin"
  LIB_DIR="/usr/local/lib/dnsset"
  SUDO="sudo"
else
  BIN_DIR="${HOME}/.local/bin"
  LIB_DIR="${HOME}/.local/lib/dnsset"
  SUDO=""
fi

if [ "${1:-}" = "--uninstall" ]; then
  echo "[dnsset] Removing $BIN_DIR/dnsset and $LIB_DIR..."
  $SUDO rm -f "$BIN_DIR/dnsset"
  $SUDO rm -rf "$LIB_DIR"
  echo "[dnsset] Uninstalled."
  exit 0
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "[dnsset] Error: python3 is required." >&2
  exit 1
fi

PYTHON_BIN="$(command -v python3)"
SCRIPT_DIR=""
if [ -n "${BASH_SOURCE[0]:-}" ] && [ -f "${BASH_SOURCE[0]}" ]; then
  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fi

echo "[dnsset] Installing to:"
echo "  Binary: $BIN_DIR/dnsset"
echo "  Module: $LIB_DIR"

$SUDO mkdir -p "$BIN_DIR" "$LIB_DIR"

if [ -n "$SCRIPT_DIR" ] && [ -d "$SCRIPT_DIR/dnsset" ]; then
  for f in "${FILES[@]}"; do
    $SUDO cp "$SCRIPT_DIR/dnsset/$f" "$LIB_DIR/$f"
  done
else
  if ! command -v curl >/dev/null 2>&1; then
    echo "[dnsset] Error: curl is required for remote install." >&2
    exit 1
  fi
  TMP_DIR="$(mktemp -d)"
  trap 'rm -rf "$TMP_DIR"' EXIT
  for f in "${FILES[@]}"; do
    curl -fsSL "$REPO_RAW/dnsset/$f" -o "$TMP_DIR/$f"
    $SUDO cp "$TMP_DIR/$f" "$LIB_DIR/$f"
  done
fi

LIB_PARENT="$(dirname "$LIB_DIR")"
WRAPPER_TMP="$(mktemp)"
cat << EOF > "$WRAPPER_TMP"
#!${PYTHON_BIN}
import sys
sys.path.insert(0, "${LIB_PARENT}")
from dnsset.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
EOF

$SUDO mv "$WRAPPER_TMP" "$BIN_DIR/dnsset"
$SUDO chmod 755 "$BIN_DIR/dnsset"

echo "[dnsset] Done! Run 'dnsset' to start."
if [[ ":$PATH:" != *":$BIN_DIR:"* ]]; then
  echo "[dnsset] Note: add '$BIN_DIR' to your PATH:"
  echo "  export PATH=\"$BIN_DIR:\$PATH\""
fi
