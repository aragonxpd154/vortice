"""Linux: interfaces e captura/injeção crua (AF_PACKET) com VLAN e estatísticas do kernel."""

from __future__ import annotations

import fcntl
import os
import select
import socket
import struct
import time
from pathlib import Path
from typing import Optional

from .rede_comum import Interface, Quadro

ETH_P_ALL = 0x0003
SOL_PACKET = 263
PACKET_ADD_MEMBERSHIP = 1
PACKET_STATISTICS = 6
PACKET_AUXDATA = 8
PACKET_MR_PROMISC = 1
TP_STATUS_VLAN_VALID = 1 << 4
SIOCGIFADDR = 0x8915
SIOCGIFNETMASK = 0x891B

_AUX = struct.Struct("IIIHHHH")
SYS = Path("/sys/class/net")


def _ler(caminho: Path, padrao: str = "") -> str:
    try:
        return caminho.read_text().strip()
    except OSError:
        return padrao


def _ipv4(nome: str, req: int) -> Optional[str]:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        r = fcntl.ioctl(s.fileno(), req, struct.pack("256s", nome.encode()[:15]))
        return socket.inet_ntoa(r[20:24])
    except OSError:
        return None
    finally:
        s.close()


def interface(nome: str) -> Interface:
    base = SYS / nome
    return Interface(
        nome=nome,
        mac=_ler(base / "address", "00:00:00:00:00:00"),
        cabo=_ler(base / "carrier", "0") == "1",
        sem_fio=(base / "wireless").exists() or (base / "phy80211").exists(),
        virtual=not (base / "device").exists(),
        ip=_ipv4(nome, SIOCGIFADDR),
        mascara=_ipv4(nome, SIOCGIFNETMASK),
    )


def listar() -> list[Interface]:
    nomes = sorted(p.name for p in SYS.iterdir()) if SYS.exists() else []
    return [interface(n) for n in nomes if n != "lo"]


def _prioridade(i: Interface) -> tuple:
    fisica_cabo = not i.sem_fio and not i.virtual
    preferida = i.nome.startswith(("en", "eth"))
    return (not i.cabo, not fisica_cabo, not preferida, i.nome)


def escolher() -> Optional[Interface]:
    """Interface de cabo com link, de preferência física (enx..., enp..., eth...)."""
    cands = [i for i in listar() if not i.sem_fio and not i.nome.startswith(("docker", "br-", "virbr", "veth", "tun", "tap", "wg"))]
    if not cands:
        return None
    return sorted(cands, key=_prioridade)[0]


def trocas_de_link(nome: str) -> Optional[int]:
    v = _ler(SYS / nome / "carrier_changes")
    return int(v) if v.isdigit() else None


class Captura:
    """Socket cru em modo promíscuo que também devolve a VLAN retirada pelo kernel."""

    def __init__(self, nome: str, mac: str = ""):
        self.nome = nome
        self.sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
        for opt in (getattr(socket, "SO_RCVBUFFORCE", 33), socket.SO_RCVBUF):
            try:
                self.sock.setsockopt(socket.SOL_SOCKET, opt, 16 * 1024 * 1024)
                break
            except OSError:
                continue
        self.sock.bind((nome, ETH_P_ALL))
        self.sock.setsockopt(SOL_PACKET, PACKET_AUXDATA, 1)
        idx = socket.if_nametoindex(nome)
        mreq = struct.pack("IHH8s", idx, PACKET_MR_PROMISC, 0, b"")
        self.sock.setsockopt(SOL_PACKET, PACKET_ADD_MEMBERSHIP, mreq)
        self.sock.setblocking(False)
        self.recebidos_kernel = 0
        self.descartados_kernel = 0

    def fileno(self) -> int:
        return self.sock.fileno()

    def esperar(self, segundos: float) -> bool:
        """Espera até haver quadro para ler (ou o tempo acabar)."""
        r, _, _ = select.select([self.sock], [], [], segundos)
        return bool(r)

    def ler(self, maximo: int = 512) -> list[Quadro]:
        """Lê até ``maximo`` quadros já disponíveis (não bloqueia)."""
        out = []
        recvmsg = self.sock.recvmsg
        cmsg_tam = socket.CMSG_SPACE(_AUX.size)
        for _ in range(maximo):
            try:
                dados, anc, _flags, end = recvmsg(65535, cmsg_tam)
            except (BlockingIOError, InterruptedError):
                break
            vlan = None
            for nivel, tipo, val in anc:
                if nivel == SOL_PACKET and tipo == PACKET_AUXDATA and len(val) >= _AUX.size:
                    st, _l, _s, _m, _n, tci, _tpid = _AUX.unpack_from(val)
                    if st & TP_STATUS_VLAN_VALID:
                        vlan = tci & 0x0FFF
            out.append(Quadro(time.monotonic(), dados, end[2], vlan))
        return out

    def enviar(self, quadro: bytes) -> bool:
        try:
            self.sock.send(quadro)
            return True
        except OSError:
            return False

    def estatisticas(self) -> tuple[int, int]:
        """(recebidos, descartados) acumulados — o kernel zera a cada leitura."""
        try:
            r = self.sock.getsockopt(SOL_PACKET, PACKET_STATISTICS, 8)
            pk, dr = struct.unpack("II", r)
            self.recebidos_kernel += pk
            self.descartados_kernel += dr
        except OSError:
            pass
        return self.recebidos_kernel, self.descartados_kernel

    def fechar(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


def aguardar_cabo(nome: str, aviso, intervalo: float = 1.0) -> None:
    """Fica esperando o link subir (cabo plugado), como o Faro faz."""
    avisou = False
    while not interface(nome).cabo:
        if not avisou:
            aviso(f"{nome}: sem link — aguardando o cabo ser conectado (Ctrl+C para sair)…")
            avisou = True
        time.sleep(intervalo)


def eh_root() -> bool:
    return os.geteuid() == 0


def existe(nome: str) -> bool:
    return (SYS / nome).exists()


def grupos_do_host(nome: str) -> set:
    """Grupos multicast que o próprio notebook pediu nesta interface (/proc/net/igmp)."""
    grupos, atual = set(), None
    try:
        linhas = Path("/proc/net/igmp").read_text().splitlines()[1:]
    except OSError:
        return grupos
    for linha in linhas:
        if not linha.startswith(("\t", " ")):
            partes = linha.split()
            atual = partes[1] if len(partes) > 1 else None
        elif atual == nome:
            h = linha.split()[0]
            if len(h) == 8:
                grupos.add(socket.inet_ntoa(bytes.fromhex(h)[::-1]))
    return grupos
