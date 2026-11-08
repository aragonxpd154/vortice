"""Sondas ativas: poucos quadros pequenos que só voltam se houver loop.

Dois tipos, enviados juntos em cada rodada (e em cada VLAN pedida):

* **broadcast** — origem é um MAC de sonda exclusivo (02:56:54:…). Um switch nunca
  devolve um quadro pela porta de onde ele veio; se ele voltar, alguma coisa fechou
  um caminho. Uma cópia por sonda = loopback físico em alguma porta/enlace; várias
  cópias que não param = loop de camada 2 (tempestade).
* **espelho** — unicast do notebook para ele mesmo. Nenhum switch encaminha isso de
  volta; só um loopback físico no próprio cabo/porta do notebook o devolve.

Como o MAC de sonda é exclusivo, a localização por SNMP procura exatamente esse MAC
na tabela de endereços dos switches: a porta onde ele aparece (fora a do notebook)
é por onde o loop volta.
"""

from __future__ import annotations

import os
import time
from dataclasses import dataclass, field
from typing import Optional

from . import quadros as Q

LIMITE_REFLEXO_S = 0.050   # cópias depois disso já não são "o reflexo imediato"


@dataclass
class Retorno:
    copias: int = 0
    primeira: Optional[float] = None   # latência da 1ª cópia (s)
    ultima: Optional[float] = None     # atraso da última cópia vista (s)
    tardias: int = 0                   # cópias após LIMITE_REFLEXO_S


@dataclass
class ResultadoSonda:
    enviadas: int = 0
    rodadas: int = 0
    vlans: list = field(default_factory=list)
    # por VLAN (0 = sem tag)
    broadcast: dict = field(default_factory=dict)   # vlan -> {seq: Retorno}
    espelho: dict = field(default_factory=dict)     # vlan -> {seq: Retorno}
    estrangeiras: int = 0                           # sondas de OUTRO Vórtice na rede
    vlans_cruzadas: dict = field(default_factory=dict)  # (vlan enviada, vlan vista) -> cópias

    def resumo_vlan(self, vlan: int) -> dict:
        b = self.broadcast.get(vlan, {})
        e = self.espelho.get(vlan, {})
        copias = [r.copias for r in b.values()]
        lat = [r.primeira for r in b.values() if r.primeira is not None]
        return {
            "vlan": vlan,
            "sondas": len(b),
            "voltaram": sum(1 for c in copias if c > 0),
            "copias_total": sum(copias),
            "copias_max": max(copias) if copias else 0,
            "tardias": sum(r.tardias for r in b.values()),
            "latencia_ms": round(min(lat) * 1000, 3) if lat else None,
            "espelho_voltou": sum(1 for r in e.values() if r.copias > 0),
            "espelho_lat_ms": round(min(r.primeira for r in e.values() if r.primeira is not None) * 1000, 3)
            if any(r.primeira is not None for r in e.values()) else None,
        }

    def classificar(self, vlan: int) -> str:
        """'l1_proprio', 'l1_remoto', 'l2', 'nenhum'."""
        r = self.resumo_vlan(vlan)
        if r["copias_max"] > 1 or r["tardias"] > 0:
            return "l2"
        if r["espelho_voltou"]:
            return "l1_proprio"
        if r["voltaram"]:
            return "l1_remoto"
        return "nenhum"


class Sondador:
    def __init__(self, captura, mac_real: str, vlans: Optional[list] = None):
        self.cap = captura
        self.mac_real = Q.mac_bytes(mac_real)
        self.mac_sonda = Q.novo_mac_sonda()
        self.nonce = os.urandom(8)
        self.vlans = vlans or [0]
        self.res = ResultadoSonda(vlans=list(self.vlans))
        self._envio: dict = {}  # (tipo, vlan, seq) -> monotonic
        self._seq = 0

    def rodada(self) -> None:
        self._seq += 1
        self.res.rodadas += 1
        for vlan in self.vlans:
            for tipo, dst, src in (
                (Q.SONDA_BROADCAST, Q.BROADCAST, self.mac_sonda),
                (Q.SONDA_ESPELHO, self.mac_real, self.mac_real),
            ):
                q = Q.construir_sonda(dst, src, tipo, self.nonce, self._seq, self.mac_real, vlan or None)
                self._envio[(tipo, vlan, self._seq)] = time.monotonic()
                destino = self.res.broadcast if tipo == Q.SONDA_BROADCAST else self.res.espelho
                destino.setdefault(vlan, {})[self._seq] = Retorno()
                if self.cap.enviar(q):
                    self.res.enviadas += 1

    def registrar(self, s: Q.Sonda, t: float, vlan_vista: Optional[int]) -> bool:
        """Conta um retorno. Devolve True se a sonda era nossa."""
        if s.nonce != self.nonce:
            self.res.estrangeiras += 1
            return False
        vlan = s.vlan
        vista = vlan_vista or 0
        if vista != vlan and (vlan and vista):
            # voltou em outra VLAN: é ponte entre VLANs, não um retorno comum
            k = (vlan, vista)
            self.res.vlans_cruzadas[k] = self.res.vlans_cruzadas.get(k, 0) + 1
            return True
        t0 = self._envio.get((s.tipo, vlan, s.seq))
        if t0 is None:
            return True
        tab = self.res.broadcast if s.tipo == Q.SONDA_BROADCAST else self.res.espelho
        r = tab.setdefault(vlan, {}).setdefault(s.seq, Retorno())
        atraso = max(0.0, t - t0)
        r.copias += 1
        if r.primeira is None:
            r.primeira = atraso
        r.ultima = atraso
        if atraso > LIMITE_REFLEXO_S:
            r.tardias += 1
        return True
