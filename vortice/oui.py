"""Fabricante pelo MAC (base IEEE embutida, a mesma usada no Faro)."""

from __future__ import annotations

import gzip
from pathlib import Path

_BASE: dict | None = None


def _carregar() -> dict:
    global _BASE
    if _BASE is None:
        _BASE = {}
        arq = Path(__file__).with_name("dados") / "oui.tsv.gz"
        try:
            with gzip.open(arq, "rt", encoding="utf-8") as f:
                for linha in f:
                    k, _, v = linha.rstrip("\n").partition("\t")
                    _BASE[k] = v
        except OSError:
            pass
    return _BASE


def fabricante(mac: str | bytes) -> str:
    if isinstance(mac, (bytes, bytearray)):
        b = bytes(mac)
    else:
        b = bytes(int(p, 16) for p in mac.split(":"))
    if b[0] & 0x02:
        return "(MAC local)"
    return _carregar().get(b[:3].hex().upper(), "")
