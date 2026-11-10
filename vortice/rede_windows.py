"""Windows: captura e injeção pelo Npcap (wpcap.dll, o mesmo motor do Wireshark).

Requer o Npcap instalado (https://npcap.com). A lista de adaptadores vem do Npcap e o
MAC/nome amigável ("Ethernet 2") do GetAdaptersAddresses do Windows.
"""

from __future__ import annotations

import ctypes
import os
import socket
import sys
import time
from ctypes import POINTER, Structure, byref, c_char_p, c_int, c_long, c_ubyte, c_uint, c_ulong, c_ushort, c_void_p
from typing import Optional

from .rede_comum import PACKET_OUTGOING, Interface, Quadro

SYS = None
PCAP_IF_LOOPBACK = 0x01
PCAP_IF_WIRELESS = 0x08
PCAP_IF_CONNECTION_STATUS = 0x30
PCAP_IF_CONNECTION_STATUS_CONNECTED = 0x10
PCAP_OPENFLAG_PROMISCUOUS = 1
PCAP_OPENFLAG_NOCAPTURE_LOCAL = 8
ETH_SONDA = b"\x88\xb5"


class sockaddr(Structure):
    _fields_ = [("sa_family", c_ushort), ("sa_data", c_ubyte * 14)]


class pcap_addr(Structure):
    pass


pcap_addr._fields_ = [("next", POINTER(pcap_addr)), ("addr", POINTER(sockaddr)), ("netmask", POINTER(sockaddr)),
                      ("broadaddr", POINTER(sockaddr)), ("dstaddr", POINTER(sockaddr))]


class pcap_if(Structure):
    pass


pcap_if._fields_ = [("next", POINTER(pcap_if)), ("name", c_char_p), ("description", c_char_p),
                    ("addresses", POINTER(pcap_addr)), ("flags", c_uint)]


class timeval(Structure):
    _fields_ = [("tv_sec", c_long), ("tv_usec", c_long)]


class pcap_pkthdr(Structure):
    _fields_ = [("ts", timeval), ("caplen", c_uint), ("len", c_uint)]


class pcap_stat(Structure):
    _fields_ = [("ps_recv", c_uint), ("ps_drop", c_uint), ("ps_ifdrop", c_uint)]


class IP_ADAPTER_ADDRESSES(Structure):
    pass


# só o começo da estrutura (o que usamos); a memória é do buffer do Windows
IP_ADAPTER_ADDRESSES._fields_ = [
    ("Length", c_ulong), ("IfIndex", c_ulong), ("Next", POINTER(IP_ADAPTER_ADDRESSES)),
    ("AdapterName", c_char_p), ("FirstUnicastAddress", c_void_p), ("FirstAnycastAddress", c_void_p),
    ("FirstMulticastAddress", c_void_p), ("FirstDnsServerAddress", c_void_p),
    ("DnsSuffix", ctypes.c_wchar_p), ("Description", ctypes.c_wchar_p), ("FriendlyName", ctypes.c_wchar_p),
    ("PhysicalAddress", c_ubyte * 8), ("PhysicalAddressLength", c_ulong), ("Flags", c_ulong),
    ("Mtu", c_ulong), ("IfType", c_ulong), ("OperStatus", c_int)]

_LIB = None


def _no_wine() -> bool:
    """O Wine traz um wpcap.dll próprio, sem as extensões do Npcap (setbuff, mintocopy, getevent)."""
    try:
        return hasattr(ctypes.WinDLL("ntdll"), "wine_get_version")
    except (OSError, AttributeError):
        return False


class NpcapAusente(OSError):
    pass


def _lib():
    global _LIB
    if _LIB is not None:
        return _LIB
    pasta = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "Npcap")
    candidatos = [os.path.join(pasta, "wpcap.dll"), "wpcap.dll"]
    if os.path.isdir(pasta) and hasattr(os, "add_dll_directory"):
        os.add_dll_directory(pasta)
    for c in candidatos:
        try:
            lib = ctypes.CDLL(c)
            break
        except OSError:
            continue
    else:
        raise NpcapAusente("Npcap não encontrado. Instale em https://npcap.com (o mesmo usado pelo Wireshark).")
    lib.pcap_findalldevs.argtypes = [POINTER(POINTER(pcap_if)), c_char_p]
    lib.pcap_freealldevs.argtypes = [POINTER(pcap_if)]
    lib.pcap_open_live.restype = c_void_p
    lib.pcap_open_live.argtypes = [c_char_p, c_int, c_int, c_int, c_char_p]
    if hasattr(lib, "pcap_open"):
        lib.pcap_open.restype = c_void_p
        lib.pcap_open.argtypes = [c_char_p, c_int, c_int, c_int, c_void_p, c_char_p]
    lib.pcap_next_ex.argtypes = [c_void_p, POINTER(POINTER(pcap_pkthdr)), POINTER(POINTER(c_ubyte))]
    lib.pcap_sendpacket.argtypes = [c_void_p, c_char_p, c_int]
    lib.pcap_setnonblock.argtypes = [c_void_p, c_int, c_char_p]
    lib.pcap_stats.argtypes = [c_void_p, POINTER(pcap_stat)]
    lib.pcap_close.argtypes = [c_void_p]
    lib.pcap_geterr.restype = c_char_p
    lib.pcap_geterr.argtypes = [c_void_p]
    for f, args in (("pcap_getevent", [c_void_p]), ("pcap_setbuff", [c_void_p, c_int]),
                    ("pcap_setmintocopy", [c_void_p, c_int])):
        if hasattr(lib, f):
            getattr(lib, f).argtypes = args
    if hasattr(lib, "pcap_getevent"):
        lib.pcap_getevent.restype = c_void_p
    _LIB = lib
    return lib


def _adaptadores() -> dict:
    """{GUID: (apelido, mac, tipo, status)} pelo GetAdaptersAddresses."""
    out = {}
    try:
        iphlp = ctypes.WinDLL("iphlpapi.dll")
    except (OSError, AttributeError):
        return out
    tam = c_ulong(32 * 1024)
    for _ in range(3):
        buf = ctypes.create_string_buffer(tam.value)
        r = iphlp.GetAdaptersAddresses(0, 0x2 | 0x4 | 0x8, None, buf, byref(tam))
        if r == 0:
            break
        if r != 111:  # ERROR_BUFFER_OVERFLOW
            return out
    else:
        return out
    p = ctypes.cast(buf, POINTER(IP_ADAPTER_ADDRESSES))
    while p:
        a = p.contents
        guid = (a.AdapterName or b"").decode(errors="replace").upper()
        mac = ":".join(f"{a.PhysicalAddress[i]:02x}" for i in range(min(6, a.PhysicalAddressLength)))
        out[guid] = (a.FriendlyName or "", mac or "00:00:00:00:00:00", a.IfType, a.OperStatus)
        p = a.Next
    return out


def _guid(nome: str) -> str:
    i = nome.find("{")
    return nome[i:].upper() if i >= 0 else nome.upper()


def listar() -> list[Interface]:
    lib = _lib()
    err = ctypes.create_string_buffer(256)
    todos = POINTER(pcap_if)()
    if lib.pcap_findalldevs(byref(todos), err) != 0:
        raise OSError(err.value.decode(errors="replace"))
    adapt = _adaptadores()
    out = []
    p = todos
    while p:
        d = p.contents
        nome = d.name.decode(errors="replace")
        ip = mascara = None
        a = d.addresses
        while a:
            ad = a.contents
            if ad.addr and ad.addr.contents.sa_family == socket.AF_INET:
                ip = socket.inet_ntoa(bytes(ad.addr.contents.sa_data[2:6]))
                if ad.netmask:
                    mascara = socket.inet_ntoa(bytes(ad.netmask.contents.sa_data[2:6]))
            a = ad.next
        apelido, mac, iftype, status = adapt.get(_guid(nome), ("", "00:00:00:00:00:00", 0, 0))
        conectado = (d.flags & PCAP_IF_CONNECTION_STATUS) == PCAP_IF_CONNECTION_STATUS_CONNECTED or status == 1
        if not d.flags & PCAP_IF_LOOPBACK and "loopback" not in nome.lower():
            out.append(Interface(
                nome=nome, mac=mac, cabo=conectado,
                sem_fio=bool(d.flags & PCAP_IF_WIRELESS) or iftype == 71,
                virtual=iftype not in (6, 71) or "virtual" in (d.description or b"").decode(errors="replace").lower(),
                ip=ip, mascara=mascara, apelido=apelido or (d.description or b"").decode(errors="replace")))
        p = d.next
    lib.pcap_freealldevs(todos)
    return out


def interface(nome: str) -> Interface:
    for i in listar():
        if nome in (i.nome, i.apelido) or _guid(nome) == _guid(i.nome):
            return i
    raise OSError(f"interface {nome} não encontrada")


def existe(nome: str) -> bool:
    try:
        interface(nome)
        return True
    except OSError:
        return False


def escolher() -> Optional[Interface]:
    cands = [i for i in listar() if not i.sem_fio]
    if not cands:
        return None
    return sorted(cands, key=lambda i: (not i.cabo, i.virtual, i.rotulo))[0]


def trocas_de_link(nome: str) -> Optional[int]:
    return None


def aguardar_cabo(nome: str, aviso, intervalo: float = 1.0) -> None:
    avisou = False
    while not interface(nome).cabo:
        if not avisou:
            aviso(f"{interface(nome).rotulo}: sem link — aguardando o cabo ser conectado (Ctrl+C para sair)…")
            avisou = True
        time.sleep(intervalo)


def eh_root() -> bool:
    return True  # o Npcap padrão não exige administrador; se exigir, a abertura avisa


class Captura:
    def __init__(self, nome: str, mac: str = ""):
        lib = self.lib = _lib()
        self.nome = nome
        self.mac = bytes.fromhex(mac.replace(":", "")) if mac else b""
        err = ctypes.create_string_buffer(512)
        p = None
        self.filtra_local = False
        self.wine = _no_wine()
        if hasattr(lib, "pcap_open") and not self.wine:
            # NOCAPTURE_LOCAL: o Npcap não devolve para nós os quadros que nós mesmos injetamos
            p = lib.pcap_open(nome.encode(), 65535, PCAP_OPENFLAG_PROMISCUOUS | PCAP_OPENFLAG_NOCAPTURE_LOCAL,
                              1, None, err)
            self.filtra_local = bool(p)
        if not p:
            p = lib.pcap_open_live(nome.encode(), 65535, 1, 1, err)
            # o wpcap do Wine usa a libpcap do Linux, que não devolve ao próprio handle o que ele envia
            self.filtra_local = self.wine
        if not p:
            msg = err.value.decode(errors="replace")
            raise OSError(f"não foi possível abrir {nome}: {msg}. Rode como administrador se o Npcap "
                          "foi instalado com acesso restrito.")
        self.p = p
        if not self.wine:  # extensões do Npcap; o wpcap do Wine aborta se forem chamadas
            if hasattr(lib, "pcap_setbuff"):
                lib.pcap_setbuff(p, 16 * 1024 * 1024)
            if hasattr(lib, "pcap_setmintocopy"):
                lib.pcap_setmintocopy(p, 0)
        lib.pcap_setnonblock(p, 1, err)
        self.evento = lib.pcap_getevent(p) if hasattr(lib, "pcap_getevent") and not self.wine else None
        self._k32 = ctypes.WinDLL("kernel32") if sys.platform == "win32" else None
        self._injetados: dict = {}  # quadro -> nº de ecos locais a descartar (sem NOCAPTURE_LOCAL)

    def esperar(self, segundos: float) -> bool:
        if self.evento and self._k32:
            return self._k32.WaitForSingleObject(c_void_p(self.evento), int(max(0, segundos) * 1000)) == 0
        time.sleep(min(segundos, 0.02))
        return True

    def ler(self, maximo: int = 512) -> list[Quadro]:
        out = []
        hdr = POINTER(pcap_pkthdr)()
        dados = POINTER(c_ubyte)()
        for _ in range(maximo):
            r = self.lib.pcap_next_ex(self.p, byref(hdr), byref(dados))
            if r != 1:
                break
            b = ctypes.string_at(dados, hdr.contents.caplen)
            out.append(Quadro(time.monotonic(), b, self._tipo(b), None))
        return out

    def _tipo(self, b: bytes) -> int:
        n = self._injetados.get(b, 0)
        if n:  # eco local de um quadro que nós injetamos (Npcap sem NOCAPTURE_LOCAL)
            self._injetados[b] = n - 1
            return PACKET_OUTGOING
        if self.mac and b[6:12] == self.mac:
            sonda = b[12:14] == ETH_SONDA or (b[12:14] == b"\x81\x00" and b[16:18] == ETH_SONDA)
            if not sonda:
                return PACKET_OUTGOING  # sem direção no Npcap: o que tem o nosso MAC é tratado como saída
        if b[0:6] == b"\xff" * 6:
            return 1
        return 2 if b[0] & 1 else 0

    def enviar(self, quadro: bytes) -> bool:
        ok = self.lib.pcap_sendpacket(self.p, quadro, len(quadro)) == 0
        if ok and not self.filtra_local:
            self._injetados[quadro] = self._injetados.get(quadro, 0) + 1
        return ok

    def estatisticas(self) -> tuple[int, int]:
        st = pcap_stat()
        if self.lib.pcap_stats(self.p, byref(st)) == 0:
            return st.ps_recv, st.ps_drop
        return 0, 0

    def fechar(self) -> None:
        if self.p:
            self.lib.pcap_close(self.p)
            self.p = None


def grupos_do_host(nome: str) -> set:
    """No Windows não há leitura simples; considera que o notebook não pediu grupos de TS."""
    return set()
