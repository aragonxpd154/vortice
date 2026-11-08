"""Tipos comuns às implementações de rede (Linux e Windows)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

PACKET_OUTGOING = 4


@dataclass
class Interface:
    nome: str
    mac: str
    cabo: bool
    sem_fio: bool
    virtual: bool
    ip: Optional[str]
    mascara: Optional[str]
    apelido: str = ""          # nome amigável (Windows: "Ethernet 2")

    @property
    def descricao(self) -> str:
        tipo = "Wi-Fi" if self.sem_fio else ("virtual" if self.virtual else "cabo")
        estado = "conectado" if self.cabo else "sem link"
        ip = f"{self.ip}/{self.mascara}" if self.ip else "sem IP"
        nome = f"{self.apelido} ({self.nome})" if self.apelido else self.nome
        return f"{nome:<16} {self.mac}  {tipo:<7} {estado:<10} {ip}"

    @property
    def rotulo(self) -> str:
        return self.apelido or self.nome


@dataclass
class Quadro:
    t: float              # time.monotonic()
    dados: bytes
    tipo_pacote: int      # 0 host, 1 broadcast, 2 multicast, 3 outro host, 4 saída
    vlan: Optional[int]

    @property
    def saida(self) -> bool:
        return self.tipo_pacote == PACKET_OUTGOING
