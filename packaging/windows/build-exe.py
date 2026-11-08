"""Gera o vortice.exe (arquivo único, sem precisar de Python instalado).

No Windows:
    py -m pip install pyinstaller
    py packaging\\windows\\build-exe.py

Resultado: dist\\vortice_<versão>_windows_x64.exe
O PC onde o .exe vai rodar precisa do Npcap (https://npcap.com), o mesmo do Wireshark.
"""

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

AQUI = Path(__file__).resolve().parent
RAIZ = AQUI.parent.parent
VERSAO = re.search(r'__version__ = "([^"]+)"', (RAIZ / "vortice" / "__init__.py").read_text()).group(1)


def arquivo_de_versao() -> Path:
    t = tuple(int(x) for x in VERSAO.split(".")) + (0,)
    modelo = (AQUI / "versao.txt").read_text(encoding="utf-8")
    modelo = re.sub(r"filevers=\([^)]*\)", f"filevers={t}", modelo)
    modelo = re.sub(r"prodvers=\([^)]*\)", f"prodvers={t}", modelo)
    modelo = re.sub(r"'(FileVersion|ProductVersion)', '[^']*'", lambda m: f"'{m.group(1)}', '{VERSAO}'", modelo)
    destino = RAIZ / "build" / "versao.txt"
    destino.parent.mkdir(exist_ok=True)
    destino.write_text(modelo, encoding="utf-8")
    return destino


def main() -> int:
    dist, build = RAIZ / "dist", RAIZ / "build" / "pyinstaller"
    cmd = [sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", "--onefile", "--console",
           "--name", "vortice", "--icon", str(AQUI / "vortice.ico"), "--version-file", str(arquivo_de_versao()),
           "--add-data", f"{RAIZ / 'vortice' / 'dados' / 'oui.tsv.gz'}{os.pathsep}vortice/dados",
           "--paths", str(RAIZ), "--distpath", str(dist), "--workpath", str(build), "--specpath", str(build),
           str(AQUI / "vortice_exe.py")]
    r = subprocess.call(cmd)
    if r:
        return r
    final = dist / f"vortice_{VERSAO}_windows_x64.exe"
    shutil.move(str(dist / "vortice.exe"), str(final))
    print(final)
    return 0


if __name__ == "__main__":
    sys.exit(main())
