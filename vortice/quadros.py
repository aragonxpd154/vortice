"""Decodificadores de quadros Ethernet: 802.1Q, STP/RSTP/MSTP/PVST+, LLDP, CDP,
ARP e a sonda própria do Vórtice.

Tudo aqui é puro (sem sockets) para poder ser testado sem root.
"""

from __future__ import annotations

import os
import socket
import struct
from dataclasses import dataclass, field
from typing import Optional

BROADCAST = b"\xff" * 6
MAC_STP = bytes.fromhex("0180c2000000")
MAC_LLDP = (bytes.fromhex("0180c200000e"), bytes.fromhex("0180c2000003"), bytes.fromhex("0180c2000000"))
MAC_CISCO = bytes.fromhex("01000ccccccc")  # CDP/VTP/DTP
MAC_PVST = bytes.fromhex("01000ccccccd")

ETH_VLAN = (0x8100, 0x88A8, 0x9100)
ETH_ARP = 0x0806
ETH_LLDP = 0x88CC
ETH_SONDA = 0x88B5  # IEEE "local experimental" — não conflita com nada em produção
MAGICA = b"VRTX"

SONDA_BROADCAST = 1  # broadcast com MAC de sonda: revela loops de camada 2 e loops em outras portas
SONDA_ESPELHO = 2    # unicast para o próprio MAC: só volta se o enlace estiver em loopback físico


# ---------------------------------------------------------------- utilidades

def mac_str(b: bytes) -> str:
    return ":".join(f"{x:02x}" for x in b)


def mac_bytes(s: str) -> bytes:
    s = s.strip().lower().replace("-", ":").replace(".", "")
    if ":" in s:
        return bytes(int(p, 16) for p in s.split(":"))
    return bytes.fromhex(s)


def mac_local(b: bytes) -> bool:
    """MAC administrado localmente (bit U/L ligado)."""
    return bool(b[0] & 0x02)


def mac_multicast(b: bytes) -> bool:
    return bool(b[0] & 0x01)


# ---------------------------------------------------------------- Ethernet

@dataclass
class Ethernet:
    dst: bytes
    src: bytes
    vlan: Optional[int]
    tipo: int                 # ethertype, ou 0 quando é LLC (campo de tamanho)
    carga: bytes
    llc: Optional[tuple] = None   # (dsap, ssap, ctrl)
    snap: Optional[tuple] = None  # (oui:int, pid:int)

    @property
    def broadcast(self) -> bool:
        return self.dst == BROADCAST

    @property
    def multicast(self) -> bool:
        return mac_multicast(self.dst) and not self.broadcast


def ethernet(dados: bytes, vlan_aux: Optional[int] = None) -> Optional[Ethernet]:
    """Decodifica o cabeçalho Ethernet. ``vlan_aux`` é a VLAN que o kernel retirou
    do quadro (PACKET_AUXDATA); tags que ainda estejam no quadro também são lidas."""
    if len(dados) < 14:
        return None
    dst, src = dados[0:6], dados[6:12]
    tipo = struct.unpack_from("!H", dados, 12)[0]
    pos = 14
    vlan = vlan_aux
    while tipo in ETH_VLAN and len(dados) >= pos + 4:
        tci, tipo = struct.unpack_from("!HH", dados, pos)
        if vlan is None:
            vlan = tci & 0x0FFF
        pos += 4
    carga = dados[pos:]
    if tipo <= 1500:  # 802.3 com LLC
        tam = min(tipo, len(carga))
        carga = carga[:tam]
        if len(carga) < 3:
            return Ethernet(dst, src, vlan, 0, carga)
        llc = (carga[0], carga[1], carga[2])
        if llc[0] == 0xAA and llc[1] == 0xAA and len(carga) >= 8:
            oui = int.from_bytes(carga[3:6], "big")
            pid = struct.unpack_from("!H", carga, 6)[0]
            return Ethernet(dst, src, vlan, 0, carga[8:], llc, (oui, pid))
        return Ethernet(dst, src, vlan, 0, carga[3:], llc)
    return Ethernet(dst, src, vlan, tipo, carga)


# ---------------------------------------------------------------- STP

PAPEIS = {0: "desconhecido", 1: "alternate/backup", 2: "root", 3: "designated"}


def bridge_id_str(prio: int, mac: bytes) -> str:
    return f"{prio}/{mac_str(mac)}"


@dataclass
class BPDU:
    protocolo: str            # STP, RSTP, MSTP, TCN
    tipo: int
    flags: int = 0
    raiz_prio: int = 0
    raiz_mac: bytes = b""
    custo: int = 0
    bridge_prio: int = 0
    bridge_mac: bytes = b""
    porta_prio: int = 0
    porta_num: int = 0
    vlan_pvst: Optional[int] = None

    @property
    def tc(self) -> bool:
        return bool(self.flags & 0x01) or self.tipo == 0x80

    @property
    def papel(self) -> str:
        if self.protocolo in ("RSTP", "MSTP"):
            return PAPEIS[(self.flags >> 2) & 0x03]
        return "-"

    @property
    def encaminhando(self) -> Optional[bool]:
        if self.protocolo in ("RSTP", "MSTP"):
            return bool(self.flags & 0x20)
        return None

    @property
    def raiz(self) -> str:
        return bridge_id_str(self.raiz_prio, self.raiz_mac)

    @property
    def bridge(self) -> str:
        return bridge_id_str(self.bridge_prio, self.bridge_mac)

    @property
    def porta(self) -> str:
        return f"{self.porta_prio}.{self.porta_num}"


def bpdu(eth: Ethernet) -> Optional[BPDU]:
    """Reconhece BPDUs IEEE (LLC 42/42) e Cisco PVST+ (SNAP 00000c/010b)."""
    if eth.llc and eth.llc[0] == 0x42 and eth.llc[1] == 0x42 and eth.snap is None:
        corpo = eth.carga
    elif eth.snap == (0x00000C, 0x010B):
        corpo = eth.carga
    else:
        return None
    if len(corpo) < 4 or corpo[0:2] != b"\x00\x00":
        return None
    versao, tipo = corpo[2], corpo[3]
    if tipo == 0x80:
        return BPDU("TCN", tipo)
    if tipo not in (0x00, 0x02) or len(corpo) < 35:
        return None
    flags = corpo[4]
    rp, rmac = struct.unpack_from("!H", corpo, 5)[0], corpo[7:13]
    custo = struct.unpack_from("!I", corpo, 13)[0]
    bp, bmac = struct.unpack_from("!H", corpo, 17)[0], corpo[19:25]
    pid = struct.unpack_from("!H", corpo, 25)[0]
    proto = {0: "STP", 2: "RSTP", 3: "MSTP"}.get(versao, f"v{versao}")
    if tipo == 0x00:
        proto = "STP"
    b = BPDU(proto, tipo, flags, rp, rmac, custo, bp, bmac, pid >> 12, pid & 0x0FFF)
    if eth.snap:  # PVST+: TLV de VLAN de origem no fim (tipo 0, tamanho 2)
        resto = corpo[36:] if tipo == 0x02 else corpo[35:]
        i = resto.find(b"\x00\x00\x00\x02")
        if i >= 0 and len(resto) >= i + 6:
            b.vlan_pvst = struct.unpack_from("!H", resto, i + 4)[0]
    return b


# ---------------------------------------------------------------- LLDP / CDP

@dataclass
class Vizinho:
    protocolo: str                      # LLDP ou CDP
    chassi: str                         # identificador único do equipamento
    porta: str                          # porta do equipamento que enviou
    nome: str = ""
    descricao_porta: str = ""
    descricao: str = ""
    ip_gerencia: Optional[str] = None
    vlan_nativa: Optional[int] = None
    extras: dict = field(default_factory=dict)

    @property
    def rotulo(self) -> str:
        return self.nome or self.chassi


def _lldp_id(subtipo: int, valor: bytes) -> str:
    if subtipo in (4, 3) and len(valor) == 6:  # endereço MAC
        return mac_str(valor)
    if subtipo == 5 and len(valor) >= 5 and valor[0] == 1:  # endereço de rede IPv4
        return socket.inet_ntoa(valor[1:5])
    return valor.decode("utf-8", "replace").strip("\x00 ")


def lldp(eth: Ethernet) -> Optional[Vizinho]:
    if eth.tipo != ETH_LLDP:
        return None
    d, i = eth.carga, 0
    chassi = porta = ""
    v = Vizinho("LLDP", "", "")
    while i + 2 <= len(d):
        cab = struct.unpack_from("!H", d, i)[0]
        t, n = cab >> 9, cab & 0x1FF
        val = d[i + 2:i + 2 + n]
        i += 2 + n
        if t == 0:
            break
        if t == 1 and val:
            chassi = _lldp_id(val[0], val[1:])
        elif t == 2 and val:
            porta = _lldp_id(val[0], val[1:])
        elif t == 4:
            v.descricao_porta = val.decode("utf-8", "replace").strip("\x00 ")
        elif t == 5:
            v.nome = val.decode("utf-8", "replace").strip("\x00 ")
        elif t == 6:
            v.descricao = val.decode("utf-8", "replace").strip("\x00 ")
        elif t == 8 and len(val) >= 6 and val[1] == 1 and val[0] == 5:
            v.ip_gerencia = socket.inet_ntoa(val[2:6])
        elif t == 127 and len(val) >= 6 and val[0:3] == b"\x00\x80\xc2" and val[3] == 1:
            v.vlan_nativa = struct.unpack_from("!H", val, 4)[0]
    if not chassi:
        return None
    v.chassi, v.porta = chassi, porta
    return v


def cdp(eth: Ethernet) -> Optional[Vizinho]:
    if eth.snap != (0x00000C, 0x2000) or len(eth.carga) < 4:
        return None
    d, i = eth.carga, 4
    v = Vizinho("CDP", "", "")
    while i + 4 <= len(d):
        t, n = struct.unpack_from("!HH", d, i)
        if n < 4:
            break
        val = d[i + 4:i + n]
        i += n
        if t == 0x0001:
            v.chassi = v.nome = val.decode("utf-8", "replace").strip("\x00 ")
        elif t == 0x0003:
            v.porta = val.decode("utf-8", "replace").strip("\x00 ")
        elif t == 0x0005:
            v.descricao = val.decode("utf-8", "replace").strip("\x00 ").splitlines()[0] if val else ""
        elif t == 0x0006:
            v.extras["plataforma"] = val.decode("utf-8", "replace").strip("\x00 ")
        elif t == 0x000A and len(val) >= 2:
            v.vlan_nativa = struct.unpack_from("!H", val)[0]
        elif t in (0x0002, 0x0016) and len(val) >= 4 and v.ip_gerencia is None:
            j, qtd = 4, struct.unpack_from("!I", val)[0]
            for _ in range(qtd):
                if j + 2 > len(val):
                    break
                ptipo, plen = val[j], val[j + 1]
                proto = val[j + 2:j + 2 + plen]
                j += 2 + plen
                alen = struct.unpack_from("!H", val, j)[0]
                end = val[j + 2:j + 2 + alen]
                j += 2 + alen
                if ptipo == 1 and proto == b"\xcc" and alen == 4:
                    v.ip_gerencia = socket.inet_ntoa(end)
                    break
    return v if v.chassi else None


# ---------------------------------------------------------------- ARP

def arp_origem(eth: Ethernet) -> Optional[tuple]:
    """(MAC, IP) do remetente de um ARP."""
    if eth.tipo != ETH_ARP or len(eth.carga) < 28:
        return None
    d = eth.carga
    return mac_str(d[8:14]), socket.inet_ntoa(d[14:18])


# ---------------------------------------------------------------- sonda do Vórtice

_FMT_SONDA = "!4sBB8sIQ6sH"  # mágica, versão, tipo, nonce, seq, t_envio_ns, MAC real, vlan
_TAM_SONDA = struct.calcsize(_FMT_SONDA)


@dataclass
class Sonda:
    tipo: int
    nonce: bytes
    seq: int
    t_envio_ns: int
    origem: bytes
    vlan: int


def construir_sonda(dst: bytes, src: bytes, tipo: int, nonce: bytes, seq: int,
                    origem: bytes, vlan: Optional[int] = None, t_ns: Optional[int] = None) -> bytes:
    cab = dst + src
    if vlan:
        cab += struct.pack("!HH", 0x8100, vlan & 0x0FFF)
    cab += struct.pack("!H", ETH_SONDA)
    t_ns = t_ns if t_ns is not None else _agora_ns()
    corpo = struct.pack(_FMT_SONDA, MAGICA, 1, tipo, nonce, seq, t_ns, origem, vlan or 0)
    corpo += b"Vortice: teste de loop (inofensivo)"
    q = cab + corpo
    return q + b"\x00" * max(0, 60 - len(q))


def sonda(eth: Ethernet) -> Optional[Sonda]:
    if eth.tipo != ETH_SONDA or len(eth.carga) < _TAM_SONDA or eth.carga[:4] != MAGICA:
        return None
    _, _, tipo, nonce, seq, t, origem, vlan = struct.unpack_from(_FMT_SONDA, eth.carga)
    return Sonda(tipo, nonce, seq, t, origem, vlan)


def novo_mac_sonda() -> bytes:
    """MAC administrado localmente 02:56:54:xx:xx:xx ("VT"), único por execução."""
    return b"\x02\x56\x54" + os.urandom(3)


def _agora_ns() -> int:
    import time
    return time.monotonic_ns()
