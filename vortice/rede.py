"""Escolhe a implementação de rede do sistema: AF_PACKET no Linux, Npcap no Windows."""

import sys

from .rede_comum import Interface, Quadro  # noqa: F401

if sys.platform == "win32":
    from .rede_windows import (SYS, Captura, aguardar_cabo, eh_root, escolher, existe,  # noqa: F401
                               grupos_do_host, interface, listar, trocas_de_link)
else:
    from .rede_linux import (SYS, Captura, aguardar_cabo, eh_root, escolher, existe,  # noqa: F401
                             grupos_do_host, interface, listar, trocas_de_link)

__all__ = ["Interface", "Quadro", "SYS", "Captura", "aguardar_cabo", "eh_root", "escolher", "existe", "grupos_do_host", "interface",
           "listar", "trocas_de_link"]
