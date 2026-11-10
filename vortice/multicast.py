"""Multicast e IGMP: o lado "broadcast" da rede.

O que é observado (só escuta, nada é transmitido):

* **IGMP** v1/v2/v3: quem é o querier de cada VLAN (IP, MAC, versão, intervalo das
  consultas), queriers concorrentes, versões misturadas, querier com IP 0.0.0.0,
  e quem pediu cada grupo (reports/leaves);
* **fluxos multicast**: taxa, tipo (MPEG-TS sobre UDP, RTP/TS ou UDP), erros de
  continuidade (CC) do TS, perdas de sequência RTP e interrupções do fluxo;
* **inundação**: grupos que chegam ao notebook sem ele ter pedido (o IGMP snooping
  não está filtrando, ou a tabela foi esvaziada por uma mudança de topologia);
* **correlação**: erros e interrupções logo depois de uma mudança de topologia STP
  ou de uma tempestade, o mecanismo que derruba redes SFN.
"""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass, field
from typing import Optional

IPPROTO_IGMP = 2
IPPROTO_UDP = 17
TS = 188
JANELA_CORRELACAO_S = 10
INTERVALO_PADRAO_QUERY_S = 125
MAX_FLUXOS = 64
GRUPOS_CONTROLE = {"239.255.255.250"}  # SSDP: sempre inundado, não é TS


def ip_str(b: bytes) -> str:
    return socket.inet_ntoa(b)


def link_local(grupo: str) -> bool:
    return grupo.startswith("224.0.0.")


# ---------------------------------------------------------------- decodificadores

@dataclass
class IPv4:
    origem: str
    destino: str
    protocolo: int
    carga: bytes
    ttl: int


def ipv4(carga: bytes) -> Optional[IPv4]:
    if len(carga) < 20 or carga[0] >> 4 != 4:
        return None
    ihl = (carga[0] & 0x0F) * 4
    total = struct.unpack_from("!H", carga, 2)[0]
    frag = struct.unpack_from("!H", carga, 6)[0] & 0x1FFF
    if ihl < 20 or frag:  # fragmentos seguintes não têm cabeçalho UDP/IGMP
        return None
    fim = min(total, len(carga)) if total >= ihl else len(carga)
    return IPv4(ip_str(carga[12:16]), ip_str(carga[16:20]), carga[9], carga[ihl:fim], carga[8])


@dataclass
class IGMP:
    tipo: str                 # consulta, report, leave
    versao: int
    grupo: str = "0.0.0.0"    # na consulta geral, 0.0.0.0
    max_resp: float = 0.0     # s
    qqic: Optional[int] = None
    registros: list = field(default_factory=list)  # v3: (tipo_registro, grupo, [fontes])


def igmp(p: bytes, tam_ip: int = 0) -> Optional[IGMP]:
    if len(p) < 8:
        return None
    t = p[0]
    grupo = ip_str(p[4:8])
    if t == 0x11:
        if len(p) >= 12:
            mrc = p[1]
            qqic = p[9]
            return IGMP("consulta", 3, grupo, _codigo_v3(mrc) / 10, _codigo_v3(qqic))
        return IGMP("consulta", 2 if p[1] else 1, grupo, p[1] / 10)
    if t == 0x12:
        return IGMP("report", 1, grupo)
    if t == 0x16:
        return IGMP("report", 2, grupo)
    if t == 0x17:
        return IGMP("leave", 2, grupo)
    if t == 0x22:
        n = struct.unpack_from("!H", p, 6)[0]
        i, regs = 8, []
        for _ in range(n):
            if i + 8 > len(p):
                break
            rt, aux, ns = p[i], p[i + 1], struct.unpack_from("!H", p, i + 2)[0]
            g = ip_str(p[i + 4:i + 8])
            fontes = [ip_str(p[i + 8 + 4 * k:i + 12 + 4 * k]) for k in range(ns) if i + 12 + 4 * k <= len(p)]
            regs.append((rt, g, fontes))
            i += 8 + 4 * ns + 4 * aux
        saiu = all((rt == 3 and not f) or rt == 6 for rt, _g, f in regs) and regs
        return IGMP("leave" if saiu else "report", 3, regs[0][1] if regs else "0.0.0.0", registros=regs)
    return None


def _codigo_v3(c: int) -> int:
    """Código de tempo do IGMPv3 (RFC 3376, 4.1.1 e 4.1.7)."""
    if c < 128:
        return c
    exp, mant = (c >> 4) & 0x07, c & 0x0F
    return (mant | 0x10) << (exp + 3)


# ---------------------------------------------------------------- estado

@dataclass
class Fluxo:
    vlan: int
    grupo: str
    origem: str
    porta: int
    mac: bytes
    t0: float
    t: float
    pacotes: int = 0
    bytes: int = 0
    tipo: str = "UDP"
    intervalo: float = 0.0           # média móvel do intervalo entre pacotes
    interrupcoes: list = field(default_factory=list)   # (t_relativo, duração_s)
    erros_cc: list = field(default_factory=list)       # t_relativo de cada erro (até 500)
    total_cc: int = 0
    perdas_rtp: int = 0
    perdas_rtp_ev: list = field(default_factory=list)  # (t_relativo, nº perdido) (até 500)
    ultimo_rtp: Optional[int] = None
    pids: dict = field(default_factory=dict)            # pid -> último CC

    def mbps(self) -> float:
        dur = self.t - self.t0
        return self.bytes * 8 / dur / 1e6 if dur > 0.5 else 0.0


@dataclass
class Querier:
    vlan: int
    ip: str
    mac: bytes
    versoes: set = field(default_factory=set)
    tempos: list = field(default_factory=list)
    max_resp: float = 0.0
    qqic: Optional[int] = None

    def intervalo(self) -> Optional[float]:
        if len(self.tempos) < 2:
            return None
        d = [b - a for a, b in zip(self.tempos, self.tempos[1:]) if b - a > 0.5]
        return sum(d) / len(d) if d else None


class AnaliseMulticast:
    def __init__(self, inicio: float, mac_real: bytes):
        self.inicio = inicio
        self.mac_real = mac_real
        self.queriers: dict = {}            # (vlan, ip) -> Querier
        self.membros: dict = {}             # (vlan, grupo) -> {ip: (mac, versão, t)}
        self.saidas: dict = {}              # (vlan, grupo) -> nº de leaves
        self.ssm: set = set()               # (vlan, grupo) pedidos com fonte (SSM)
        self.versoes_hosts: dict = {}       # vlan -> {versões dos reports}
        self.fluxos: dict = {}              # (vlan, grupo, origem, porta) -> Fluxo
        self.fluxos_ignorados = 0
        self.grupos_do_host: set = set()
        self.t_fim = inicio

    # ------------------------------------------------------------ entrada

    def processar(self, t: float, eth) -> None:
        ip = ipv4(eth.carga)
        if ip is None:
            return
        self.t_fim = t
        vlan = eth.vlan or 0
        if ip.protocolo == IPPROTO_IGMP:
            g = igmp(ip.carga)
            if g:
                self._igmp(t, vlan, eth.src, ip, g)
            return
        if ip.protocolo != IPPROTO_UDP or len(ip.carga) < 8:
            return
        a = int(ip.destino.split(".")[0])
        if not 224 <= a <= 239 or link_local(ip.destino) or ip.destino in GRUPOS_CONTROLE:
            return
        if eth.src == self.mac_real:
            return
        porta = struct.unpack_from("!H", ip.carga, 2)[0]
        chave = (vlan, ip.destino, ip.origem, porta)
        f = self.fluxos.get(chave)
        if f is None:
            if len(self.fluxos) >= MAX_FLUXOS:
                self.fluxos_ignorados += 1
                return
            f = self.fluxos[chave] = Fluxo(vlan, ip.destino, ip.origem, porta, eth.src, t, t)
        else:
            gap = t - f.t
            if f.pacotes > 20 and gap > max(0.15, 8 * f.intervalo):
                f.interrupcoes.append((round(f.t - self.inicio, 2), round(gap, 3)))
            elif f.pacotes:
                f.intervalo = gap if f.pacotes == 1 else 0.95 * f.intervalo + 0.05 * gap
        f.t = t
        f.pacotes += 1
        f.bytes += len(ip.carga) + 20
        self._conteudo(f, ip.carga[8:], t)

    def _igmp(self, t: float, vlan: int, mac: bytes, ip: IPv4, g: IGMP) -> None:
        if g.tipo == "consulta":
            if g.grupo != "0.0.0.0":
                return  # consulta específica de grupo: resposta a um leave, não identifica querier
            k = (vlan, ip.origem)
            q = self.queriers.get(k)
            if q is None:
                q = self.queriers[k] = Querier(vlan, ip.origem, mac)
            q.versoes.add(g.versao)
            q.tempos.append(t)
            q.max_resp, q.qqic = g.max_resp, g.qqic
            return
        self.versoes_hosts.setdefault(vlan, set()).add(g.versao)
        if g.tipo == "leave":
            for _rt, grupo, _f in (g.registros or [(0, g.grupo, [])]):
                self.saidas[(vlan, grupo)] = self.saidas.get((vlan, grupo), 0) + 1
            return
        registros = g.registros or [(2, g.grupo, [])]
        for rt, grupo, fontes in registros:
            if rt in (3, 6) and not fontes:
                continue
            if fontes and rt in (1, 3, 5):
                self.ssm.add((vlan, grupo))
            self.membros.setdefault((vlan, grupo), {})[ip.origem] = (mac, g.versao, t)

    def _conteudo(self, f: Fluxo, dados: bytes, t: float) -> None:
        if f.pacotes == 1:
            if len(dados) >= 12 and dados[0] >> 6 == 2 and (dados[1] & 0x7F) == 33:
                f.tipo = "RTP/TS"
            elif len(dados) >= TS and len(dados) % TS == 0 and dados[0] == 0x47:
                f.tipo = "TS"
        if f.tipo == "RTP/TS":
            if len(dados) < 12:
                return
            seq = struct.unpack_from("!H", dados, 2)[0]
            if f.ultimo_rtp is not None:
                salto = (seq - f.ultimo_rtp) & 0xFFFF
                if 1 < salto < 0x8000:
                    f.perdas_rtp += salto - 1
                    if len(f.perdas_rtp_ev) < 500:
                        f.perdas_rtp_ev.append((round(t - self.inicio, 2), salto - 1))
            f.ultimo_rtp = seq
            cc = dados[0] & 0x0F
            ext = (dados[0] >> 4) & 1
            ini = 12 + 4 * cc
            if ext and len(dados) >= ini + 4:
                ini += 4 + 4 * struct.unpack_from("!H", dados, ini + 2)[0]
            dados = dados[ini:]
        elif f.tipo != "TS":
            return
        for i in range(0, len(dados) - TS + 1, TS):
            if dados[i] != 0x47:
                break
            b1, b2, b3 = dados[i + 1], dados[i + 2], dados[i + 3]
            pid = ((b1 & 0x1F) << 8) | b2
            if pid == 0x1FFF:
                continue
            afc, cc = (b3 >> 4) & 0x03, b3 & 0x0F
            descontinuidade = afc & 0x02 and dados[i + 4] > 0 and dados[i + 5] & 0x80
            ultimo = f.pids.get(pid)
            if afc & 0x01:  # só pacotes com carga incrementam o CC
                if ultimo is not None and not descontinuidade and cc != ultimo and cc != (ultimo + 1) & 0x0F:
                    f.total_cc += 1
                    if len(f.erros_cc) < 500:
                        f.erros_cc.append(round(t - self.inicio, 2))
                f.pids[pid] = cc
            elif ultimo is None:
                f.pids[pid] = cc

    # ------------------------------------------------------------ leitura

    def fluxos_ordenados(self) -> list:
        return sorted(self.fluxos.values(), key=lambda f: (f.vlan, f.grupo, f.origem))

    def inundados(self) -> list:
        """Fluxos que chegam sem o notebook ter pedido o grupo."""
        return [f for f in self.fluxos.values() if f.grupo not in self.grupos_do_host]

    def querier_eleito(self, vlan: int) -> Optional[Querier]:
        qs = [q for q in self.queriers.values() if q.vlan == vlan]
        if not qs:
            return None
        return min(qs, key=lambda q: socket.inet_aton(q.ip))

    def finalizar(self, t: float) -> None:
        """Fluxos que pararam antes do fim contam como interrupção."""
        self.t_fim = max(self.t_fim, t)
        for f in self.fluxos.values():
            parado = self.t_fim - f.t
            if f.pacotes > 20 and f.t - f.t0 > 2 and parado > max(1.0, 8 * f.intervalo):
                f.interrupcoes.append((round(f.t - self.inicio, 2), round(parado, 3)))

    def dict(self) -> dict:
        return {
            "queriers": [{"vlan": q.vlan, "ip": q.ip, "mac": q.mac.hex(":"), "versoes": sorted(q.versoes),
                          "consultas": len(q.tempos), "intervalo_s": _r(q.intervalo()),
                          "max_resp_s": q.max_resp} for q in self.queriers.values()],
            "grupos_pedidos": [{"vlan": v, "grupo": g, "membros": sorted(m), "ssm": (v, g) in self.ssm}
                               for (v, g), m in sorted(self.membros.items())],
            "fluxos": [{"vlan": f.vlan, "grupo": f.grupo, "origem": f.origem, "porta": f.porta, "tipo": f.tipo,
                        "mbps": round(f.mbps(), 3), "pacotes": f.pacotes, "erros_cc": f.total_cc,
                        "perdas_rtp": f.perdas_rtp, "interrupcoes": f.interrupcoes,
                        "pedido_pelo_notebook": f.grupo in self.grupos_do_host}
                       for f in self.fluxos_ordenados()],
            "grupos_do_notebook": sorted(self.grupos_do_host),
        }


def _r(x: Optional[float]) -> Optional[float]:
    return round(x, 1) if x is not None else None
