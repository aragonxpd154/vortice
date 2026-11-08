#!/usr/bin/env bash
# Remove o Vórtice. Uso: sudo ./desinstalar.sh
set -euo pipefail
[[ $EUID -eq 0 ]] || exec sudo "$0" "$@"
dpkg -r vortice
