#!/usr/bin/env bash
# Instala o Vórtice a partir do código (gera o .deb e instala). Uso: sudo ./instalar.sh
set -euo pipefail
cd "$(dirname "$0")"
[[ $EUID -eq 0 ]] || exec sudo "$0" "$@"
DEB="$(packaging/build-deb.sh)"
apt-get install -y "$DEB" || dpkg -i "$DEB"
echo "Pronto: procure \"Vórtice\" no menu de aplicativos ou rode:  sudo vortice"
