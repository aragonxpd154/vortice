#!/usr/bin/env bash
# Roda o Vórtice direto da pasta do projeto, sem instalar:  sudo ./vortice.sh [opções]
AQUI="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
exec env PYTHONPATH="$AQUI${PYTHONPATH:+:$PYTHONPATH}" python3 -m vortice "$@"
