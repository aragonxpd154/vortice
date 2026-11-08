#!/usr/bin/env bash
# Gera dist/vortice_<versão>_all.deb  (uso: packaging/build-deb.sh)
set -euo pipefail
RAIZ="$(cd "$(dirname "$0")/.." && pwd)"
VERSAO="$(sed -n 's/^__version__ = "\(.*\)"/\1/p' "$RAIZ/vortice/__init__.py")"
P="$RAIZ/build/deb/vortice_${VERSAO}_all"
rm -rf "$P"; mkdir -p "$P/DEBIAN" "$RAIZ/dist"

mkdir -p "$P/usr/lib/vortice/vortice/dados"
install -m 644 "$RAIZ"/vortice/*.py "$P/usr/lib/vortice/vortice/"
install -m 644 "$RAIZ/vortice/dados/oui.tsv.gz" "$P/usr/lib/vortice/vortice/dados/"
install -D -m 755 "$RAIZ/packaging/linux/vortice" "$P/usr/bin/vortice"
install -D -m 755 "$RAIZ/packaging/linux/vortice-atalho" "$P/usr/lib/vortice/vortice-atalho"
install -D -m 644 "$RAIZ/packaging/linux/vortice.desktop" "$P/usr/share/applications/vortice.desktop"
install -D -m 644 "$RAIZ/packaging/linux/io.github.aragonxpd154.vortice.metainfo.xml" \
  "$P/usr/share/metainfo/io.github.aragonxpd154.vortice.metainfo.xml"
for s in 16 24 32 48 64 128 256 512; do
  install -D -m 644 "$RAIZ/packaging/icones/vortice-$s.png" "$P/usr/share/icons/hicolor/${s}x${s}/apps/vortice.png"
done
install -D -m 644 "$RAIZ/packaging/icones/vortice.svg" "$P/usr/share/icons/hicolor/scalable/apps/vortice.svg"
install -D -m 644 "$RAIZ/packaging/icones/vortice-128.png" "$P/usr/share/pixmaps/vortice.png"
install -D -m 644 "$RAIZ/LICENSE" "$P/usr/share/doc/vortice/copyright"
gzip -9n -c "$RAIZ/CHANGELOG.md" > "$P/usr/share/doc/vortice/changelog.gz"; chmod 644 "$P/usr/share/doc/vortice/changelog.gz"

install -m 755 "$RAIZ/packaging/linux/postinst" "$RAIZ/packaging/linux/postrm" "$P/DEBIAN/"
TAM="$(du -sk "$P/usr" | cut -f1)"
cat > "$P/DEBIAN/control" <<CTRL
Package: vortice
Version: $VERSAO
Architecture: all
Maintainer: Marcos Santos <marcos.silvadeveloper@gmail.com>
Depends: python3 (>= 3.8)
Recommends: sudo
Section: net
Priority: optional
Installed-Size: $TAM
Homepage: https://github.com/aragonxpd154/vortice
Description: localiza loops de camada 1 e 2 na rede
 O Vórtice é plugado em uma porta da rede e descobre loopback físico no cabo,
 loopback em outra porta (rádio, conversor, E1/STM-1), tempestade de broadcast,
 ponte entre VLANs, portas do mesmo switch no mesmo segmento e instabilidade de
 STP. Com SNMP aponta o switch e a porta por onde o loop volta.
CTRL
find "$P" -name __pycache__ -prune -exec rm -rf {} +
dpkg-deb --root-owner-group -Zxz --build "$P" "$RAIZ/dist/vortice_${VERSAO}_all.deb" >/dev/null
echo "$RAIZ/dist/vortice_${VERSAO}_all.deb"
