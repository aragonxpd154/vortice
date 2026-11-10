"""Localização do loop pelos switches gerenciáveis (SNMP v2c).

Enquanto as sondas estão no ar, cada switch é consultado várias vezes:

* **tabela de endereços (BRIDGE-MIB / Q-BRIDGE-MIB)** — em que porta o switch
  aprendeu o MAC exclusivo da sonda. Sem loop, é sempre a porta que leva ao
  notebook. Com loop, o MAC reaparece (e oscila) na porta por onde o loop volta;
* **contadores de broadcast por porta (IF-MIB)** — por qual porta a tempestade entra;
* **contador de mudanças de topologia (BRIDGE-MIB dot1dStp)**.
"""

from __future__ import annotations

import threading
import time
from collections import Counter
from typing import Optional

from .snmp import FIM, Cliente, ErroSNMP, mac_para_oid, octetos_para_texto

SYS_DESCR = "1.3.6.1.2.1.1.1.0"
SYS_NAME = "1.3.6.1.2.1.1.5.0"
IF_DESCR = "1.3.6.1.2.1.2.2.1.2"
IF_NAME = "1.3.6.1.2.1.31.1.1.1.1"
IF_ALIAS = "1.3.6.1.2.1.31.1.1.1.18"
IF_HC_IN_BCAST = "1.3.6.1.2.1.31.1.1.1.9"
IF_IN_NUCAST = "1.3.6.1.2.1.2.2.1.12"
BASE_PORT_IFINDEX = "1.3.6.1.2.1.17.1.4.1.2"
TP_FDB_PORT = "1.3.6.1.2.1.17.4.3.1.2"
Q_FDB_DYN_COUNT = "1.3.6.1.2.1.17.7.1.2.1.1.2"
Q_TP_FDB_PORT = "1.3.6.1.2.1.17.7.1.2.2.1.2"
STP_DESDE_TC = "1.3.6.1.2.1.17.2.3.0"
STP_TCS = "1.3.6.1.2.1.17.2.4.0"


class AlvoSNMP(threading.Thread):
    def __init__(self, ip: str, comunidade: str, mac_sonda: bytes, mac_real: bytes,
                 vlans: list, porta_dica: Optional[str] = None, intervalo: float = 0.5):
        super().__init__(daemon=True, name=f"snmp-{ip}")
        self.ip = ip
        self.cli = Cliente(ip, comunidade, timeout=1.0, tentativas=2)
        self.mac_sonda, self.mac_real = mac_sonda, mac_real
        self.vlans = [v for v in vlans if v]
        self.porta_dica = porta_dica
        self.intervalo = intervalo
        self.parar = threading.Event()
        self.pronto = threading.Event()
        self.erro: Optional[str] = None
        self.nome = ip
        self.descr = ""
        self.if_nome: dict = {}
        self.if_alias: dict = {}
        self.base_para_if: dict = {}
        self.fdb_ids: list = []
        self.amostras = 0
        self.observados: dict = {}   # MAC circulando -> Counter(porta)
        self.sonda_em: Counter = Counter()
        self.real_em: Counter = Counter()
        self.sequencia_sonda: list = []
        self._bc0 = self._bc1 = None
        self._t0 = self._t1 = None
        self._bc_oid = IF_HC_IN_BCAST
        self.stp0 = self.stp1 = None
        self.desde_tc = None

    # -------------------------------------------------------------- coleta

    def run(self) -> None:
        try:
            self._preparar()
        except (ErroSNMP, OSError) as e:
            self.erro = str(e)
            self.pronto.set()
            return
        self.pronto.set()
        while not self.parar.is_set():
            try:
                self._amostrar()
            except (ErroSNMP, OSError):
                pass
            self.parar.wait(self.intervalo)
        try:
            self._bc1, self._t1 = self._contadores(), time.monotonic()
            self.stp1 = self.cli.get1(STP_TCS)
            self.desde_tc = self.cli.get1(STP_DESDE_TC)
        except (ErroSNMP, OSError):
            pass

    def _preparar(self) -> None:
        self.nome = octetos_para_texto(self.cli.get1(SYS_NAME)) or self.ip
        descr = octetos_para_texto(self.cli.get1(SYS_DESCR))
        self.descr = descr.splitlines()[0][:80] if descr else ""
        self.if_nome = {int(k): octetos_para_texto(v) for k, v in self.cli.walk(IF_NAME).items()} \
            or {int(k): octetos_para_texto(v) for k, v in self.cli.walk(IF_DESCR).items()}
        self.if_alias = {int(k): octetos_para_texto(v) for k, v in self.cli.walk(IF_ALIAS).items()}
        self.base_para_if = {int(k): v for k, v in self.cli.walk(BASE_PORT_IFINDEX).items()}
        ids = [int(k) for k in self.cli.walk(Q_FDB_DYN_COUNT, limite=256)]
        self.fdb_ids = sorted(set(ids[:64]) | set(self.vlans))
        self._bc0, self._t0 = self._contadores(), time.monotonic()
        self.stp0 = self.cli.get1(STP_TCS)

    def _contadores(self) -> dict:
        c = self.cli.walk(self._bc_oid)
        if not c and self._bc_oid == IF_HC_IN_BCAST:
            self._bc_oid = IF_IN_NUCAST
            c = self.cli.walk(self._bc_oid)
        return {int(k): v for k, v in c.items() if isinstance(v, int)}

    def observar(self, mac: bytes) -> None:
        self.observados.setdefault(mac, Counter())

    def _amostrar(self) -> None:
        macs = [self.mac_sonda, self.mac_real] + list(self.observados)[:8]
        oids, dono = [], {}
        for mac in macs:
            m = mac_para_oid(mac)
            for o in [f"{TP_FDB_PORT}.{m}"] + [f"{Q_TP_FDB_PORT}.{f}.{m}" for f in self.fdb_ids]:
                oids.append(o)
                dono[o] = mac
        res = {}
        for i in range(0, len(oids), 20):
            res.update(self.cli.get(*oids[i:i + 20]))
        self.amostras += 1
        vistas_sonda = set()
        for o, v in res.items():
            if v is FIM or not isinstance(v, int) or v <= 0 or o not in dono:
                continue
            porta, mac = self._porta(v), dono[o]
            if mac == self.mac_sonda:
                vistas_sonda.add(porta)
            elif mac == self.mac_real:
                self.real_em[porta] += 1
            else:
                self.observados[mac][porta] += 1
        for p in vistas_sonda:
            self.sonda_em[p] += 1
            if not self.sequencia_sonda or self.sequencia_sonda[-1] != p:
                self.sequencia_sonda.append(p)

    def _porta(self, base: int) -> int:
        return self.base_para_if.get(base, base)

    # -------------------------------------------------------------- leitura

    def nome_if(self, idx: int) -> str:
        n = self.if_nome.get(idx, f"ifIndex {idx}")
        a = self.if_alias.get(idx, "")
        return f"{n} ({a})" if a and a != n else n

    def porta_notebook(self) -> Optional[int]:
        if self.porta_dica:
            for idx, n in self.if_nome.items():
                if n == self.porta_dica or self.if_alias.get(idx) == self.porta_dica:
                    return idx
        if self.real_em:
            return self.real_em.most_common(1)[0][0]
        if self.sonda_em:
            return self.sonda_em.most_common(1)[0][0]
        return None

    def broadcast_por_porta(self) -> list[tuple[int, float]]:
        if not self._bc0 or not self._bc1 or not self._t1:
            return []
        dt = max(0.1, self._t1 - self._t0)
        taxas = [(i, (self._bc1[i] - self._bc0.get(i, self._bc1[i])) / dt) for i in self._bc1]
        return sorted([t for t in taxas if t[1] > 0], key=lambda x: -x[1])

    def portas_do_loop(self) -> list[int]:
        """Portas por onde o loop volta.

        * onde o MAC exclusivo da sonda reaparece (fora a porta do notebook);
        * portas comuns a dois ou mais MACs que estão oscilando;
        * com um único MAC oscilando por uma porta de broadcast anormal, as portas de broadcast anormal.
        """
        nb = self.porta_notebook()
        portas = {p for p in self.sonda_em if p != nb}
        oscilando = [set(c) for c in self.observados.values() if len(c) >= 2]
        if len(self.real_em) >= 2:
            oscilando.append(set(self.real_em))
        destacadas = {i for i, _ in self.broadcast_destacado()}
        if len(oscilando) >= 2:
            cont = Counter(p for c in oscilando for p in c)
            portas |= {p for p, n in cont.items() if n >= 2 and p != nb}
        elif len(oscilando) == 1 and oscilando[0] & destacadas:
            # um só MAC oscilando: as portas com broadcast anormal (o loop costuma ter duas) completam a pista
            portas |= {p for p in destacadas if p != nb}
        return sorted(portas)

    def macs_oscilando(self) -> list[tuple[bytes, list[int]]]:
        out = [(m, list(c)) for m, c in self.observados.items() if len(c) >= 2]
        if len(self.real_em) >= 2:
            out.append((self.mac_real, list(self.real_em)))
        return out

    def broadcast_destacado(self) -> list[tuple[int, float]]:
        """Portas com broadcast muito acima das demais (>= 5x o quartil inferior e >= 100/s)."""
        bc = self.broadcast_por_porta()
        if len(bc) < 2:
            return []
        taxas = sorted(r for _, r in bc)
        base = taxas[len(taxas) // 4]  # quartil inferior: as portas do loop não puxam a referência
        return [(i, r) for i, r in bc if r >= 100 and r >= 5 * max(base, 1)]

    def dict(self) -> dict:
        nb = self.porta_notebook()
        return {
            "ip": self.ip, "nome": self.nome, "descricao": self.descr, "erro": self.erro,
            "amostras": self.amostras,
            "porta_notebook": self.nome_if(nb) if nb else None,
            "mac_sonda_visto_em": {self.nome_if(p): n for p, n in self.sonda_em.most_common()},
            "portas_do_loop": [self.nome_if(p) for p in self.portas_do_loop()],
            "macs_oscilando": {":".join(f"{x:02x}" for x in m): [self.nome_if(p) for p in ps]
                               for m, ps in self.macs_oscilando()},
            "broadcast_por_porta": [(self.nome_if(i), round(r, 1)) for i, r in self.broadcast_por_porta()[:5]],
            "stp_mudancas_durante": (self.stp1 - self.stp0) if isinstance(self.stp1, int) and isinstance(self.stp0, int) else None,
            "stp_ultima_mudanca_s": round(self.desde_tc / 100) if isinstance(self.desde_tc, int) else None,
        }


class Localizador:
    def __init__(self, comunidade: str, mac_sonda: bytes, mac_real: bytes, vlans: list):
        self.comunidade = comunidade
        self.mac_sonda, self.mac_real = mac_sonda, mac_real
        self.vlans = vlans
        self.alvos: dict[str, AlvoSNMP] = {}
        self.observados_global: set = set()

    def adicionar(self, ip: str, porta_dica: Optional[str] = None) -> bool:
        if ip in self.alvos:
            return False
        a = AlvoSNMP(ip, self.comunidade, self.mac_sonda, self.mac_real, self.vlans, porta_dica)
        for m in self.observados_global:
            a.observar(m)
        self.alvos[ip] = a
        a.start()
        return True

    def observar(self, mac: bytes) -> None:
        if mac not in self.observados_global:
            self.observados_global.add(mac)
            for a in self.alvos.values():
                a.observar(mac)

    def encerrar(self) -> None:
        for a in self.alvos.values():
            a.parar.set()
        for a in self.alvos.values():
            a.join(timeout=8)

    def resultados(self) -> list[dict]:
        return [a.dict() for a in self.alvos.values()]

    def locais_do_loop(self, camada2: bool = False, rotulo=None) -> list[str]:
        rotulo = rotulo or (lambda m: ":".join(f"{x:02x}" for x in m))
        out = []
        for a in self.alvos.values():
            if a.erro:
                continue
            loop = a.portas_do_loop()
            nb = a.porta_notebook()
            if loop:
                portas = ", ".join(a.nome_if(p) + (f" [sonda {a.sonda_em[p]}x]" if a.sonda_em.get(p) else "")
                                   for p in loop)
                txt = f"Switch {a.nome} ({a.ip}): o loop passa pela(s) porta(s) {portas}"
                if nb:
                    txt += f" — a porta do notebook é {a.nome_if(nb)}"
                out.append(txt)
                if len(a.sequencia_sonda) > 2:
                    out.append(f"Switch {a.nome}: o MAC da sonda oscilou {len(a.sequencia_sonda) - 1}x entre portas")
                for m, ps in a.macs_oscilando()[:3]:
                    out.append(f"Switch {a.nome}: {rotulo(m)} oscilando entre "
                               + ", ".join(a.nome_if(p) for p in ps))
            if camada2:
                # broadcast alto só ajuda a localizar quando bate com as portas do loop (ou não há outra pista)
                for i, r in [x for x in a.broadcast_destacado() if x[0] in loop or not loop][:3]:
                    out.append(f"Switch {a.nome}: broadcast muito alto entrando pela porta {a.nome_if(i)} ({r:.0f}/s)")
        return out

    def falhas(self) -> list[str]:
        return [f"{a.ip}: {a.erro}" for a in self.alvos.values() if a.erro]
