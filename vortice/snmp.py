"""SNMP v1/v2c mínimo (BER) em Python puro: GET, GETNEXT, GETBULK e walk.

Também traz as funções do lado do agente (decodificar pedido, montar resposta),
usadas pelo switch simulado do laboratório.
"""

from __future__ import annotations

import os
import socket
from typing import Optional

INTEGER, OCTETS, NULL, OID, SEQ = 0x02, 0x04, 0x05, 0x06, 0x30
IPADDR, COUNTER32, GAUGE32, TIMETICKS, OPAQUE, COUNTER64 = 0x40, 0x41, 0x42, 0x43, 0x44, 0x46
NOSUCHOBJECT, NOSUCHINSTANCE, ENDOFMIB = 0x80, 0x81, 0x82
GET, GETNEXT, RESPONSE, SET, GETBULK = 0xA0, 0xA1, 0xA2, 0xA3, 0xA5

FIM = object()  # marcador para noSuch*/endOfMibView


class ErroSNMP(Exception):
    pass


# ---------------------------------------------------------------- BER

def _tam(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def tlv(tag: int, valor: bytes) -> bytes:
    return bytes([tag]) + _tam(len(valor)) + valor


def inteiro(n: int, tag: int = INTEGER) -> bytes:
    if tag == INTEGER:
        b = n.to_bytes(max(1, (n.bit_length() + 8) // 8), "big", signed=True)
    else:  # contadores/gauges são sem sinal
        b = n.to_bytes(max(1, (n.bit_length() + 7) // 8), "big")
        if b[0] & 0x80:
            b = b"\x00" + b
    return tlv(tag, b)


def oid_codificar(oid: str | tuple) -> bytes:
    p = [int(x) for x in oid.strip(".").split(".")] if isinstance(oid, str) else list(oid)
    out = bytearray([40 * p[0] + p[1]])
    for n in p[2:]:
        partes = [n & 0x7F]
        n >>= 7
        while n:
            partes.append(0x80 | (n & 0x7F))
            n >>= 7
        out += bytes(reversed(partes))
    return tlv(OID, bytes(out))


def oid_decodificar(b: bytes) -> str:
    if not b:
        return ""
    p = [b[0] // 40, b[0] % 40]
    n = 0
    for x in b[1:]:
        n = (n << 7) | (x & 0x7F)
        if not x & 0x80:
            p.append(n)
            n = 0
    return ".".join(map(str, p))


def ler_tlv(b: bytes, i: int) -> tuple[int, bytes, int]:
    tag = b[i]
    n = b[i + 1]
    i += 2
    if n & 0x80:
        k = n & 0x7F
        n = int.from_bytes(b[i:i + k], "big")
        i += k
    return tag, b[i:i + n], i + n


def ler_seq(b: bytes) -> list[tuple[int, bytes]]:
    out, i = [], 0
    while i < len(b):
        tag, v, i = ler_tlv(b, i)
        out.append((tag, v))
    return out


def valor_decodificar(tag: int, v: bytes):
    if tag == INTEGER:
        return int.from_bytes(v, "big", signed=True) if v else 0
    if tag in (COUNTER32, GAUGE32, TIMETICKS, COUNTER64):
        return int.from_bytes(v, "big") if v else 0
    if tag == OCTETS:
        return v
    if tag == OID:
        return oid_decodificar(v)
    if tag == IPADDR and len(v) == 4:
        return socket.inet_ntoa(v)
    if tag == NULL:
        return None
    if tag in (NOSUCHOBJECT, NOSUCHINSTANCE, ENDOFMIB):
        return FIM
    return v


def valor_codificar(val) -> bytes:
    """Para o agente simulado: int, bytes, str (texto), ('oid', s), ('ip', s), ('c32'|'c64'|'g32'|'tt', n)."""
    if isinstance(val, tuple):
        t, x = val
        if t == "oid":
            return oid_codificar(x)
        if t == "ip":
            return tlv(IPADDR, socket.inet_aton(x))
        return inteiro(x, {"c32": COUNTER32, "c64": COUNTER64, "g32": GAUGE32, "tt": TIMETICKS}[t])
    if isinstance(val, bool) or isinstance(val, int):
        return inteiro(int(val))
    if isinstance(val, bytes):
        return tlv(OCTETS, val)
    if isinstance(val, str):
        return tlv(OCTETS, val.encode())
    if val is FIM:
        return tlv(ENDOFMIB, b"")
    return tlv(NULL, b"")


def mensagem(versao: int, comunidade: str, pdu_tag: int, req_id: int, varbinds: list,
             a: int = 0, b: int = 0) -> bytes:
    # cada valor já vem codificado em BER (bytes) ou é None (NULL, usado nos pedidos)
    vbs = b"".join(tlv(SEQ, oid_codificar(o) + (v if v is not None else tlv(NULL, b""))) for o, v in varbinds)
    pdu = inteiro(req_id) + inteiro(a) + inteiro(b) + tlv(SEQ, vbs)
    return tlv(SEQ, inteiro(versao) + tlv(OCTETS, comunidade.encode()) + tlv(pdu_tag, pdu))


def decodificar(dados: bytes) -> dict:
    tag, corpo, _ = ler_tlv(dados, 0)
    if tag != SEQ:
        raise ErroSNMP("mensagem inválida")
    partes = ler_seq(corpo)
    versao = valor_decodificar(*partes[0])
    comunidade = partes[1][1].decode("utf-8", "replace")
    pdu_tag, pdu = partes[2]
    campos = ler_seq(pdu)
    req_id = valor_decodificar(*campos[0])
    a = valor_decodificar(*campos[1])
    b = valor_decodificar(*campos[2])
    vbs = []
    for _t, vb in ler_seq(campos[3][1]):
        (_, o), (vt, vv) = ler_seq(vb)[:2]
        vbs.append((oid_decodificar(o), vt, valor_decodificar(vt, vv)))
    return {"versao": versao, "comunidade": comunidade, "pdu": pdu_tag, "id": req_id,
            "erro": a, "indice": b, "varbinds": vbs}


# ---------------------------------------------------------------- cliente

def _oid_t(o: str) -> tuple:
    return tuple(int(x) for x in o.strip(".").split("."))


class Cliente:
    def __init__(self, host: str, comunidade: str = "public", versao: str = "2c",
                 timeout: float = 1.5, tentativas: int = 2, porta: int = 161):
        self.host, self.porta = host, porta
        self.comunidade = comunidade
        self.versao = 1 if versao == "2c" else 0
        self.timeout, self.tentativas = timeout, tentativas

    def _pedir(self, pdu: int, oids: list[str], a: int = 0, b: int = 0) -> list[tuple]:
        rid = int.from_bytes(os.urandom(3), "big")
        msg = mensagem(self.versao, self.comunidade, pdu, rid, [(o, None) for o in oids], a, b)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(self.timeout)
        try:
            for _ in range(self.tentativas):
                s.sendto(msg, (self.host, self.porta))
                try:
                    while True:
                        dados, _end = s.recvfrom(65535)
                        r = decodificar(dados)
                        if r["id"] == rid:
                            if r["erro"] and r["erro"] != 2:  # 2 = noSuchName (v1) => trata como fim
                                raise ErroSNMP(f"erro SNMP {r['erro']} em {self.host}")
                            if r["erro"] == 2:
                                return [(o, FIM) for o in oids]
                            return [(o, v) for o, _t, v in r["varbinds"]]
                except socket.timeout:
                    continue
            raise ErroSNMP(f"{self.host} não respondeu ao SNMP (comunidade/ACL?)")
        finally:
            s.close()

    def get(self, *oids: str) -> dict:
        return {o: v for o, v in self._pedir(GET, list(oids))}

    def get1(self, oid: str):
        v = self.get(oid).get(oid, FIM)
        return None if v is FIM else v

    def walk(self, base: str, limite: int = 20000) -> dict:
        """Percorre uma subárvore. Devolve {sufixo: valor} (sufixo = OID depois da base)."""
        bt = _oid_t(base)
        out, atual = {}, base
        while len(out) < limite:
            if self.versao == 1:
                vbs = self._pedir(GETBULK, [atual], 0, 25)
            else:
                vbs = self._pedir(GETNEXT, [atual])
            if not vbs:
                break
            parar = False
            for o, v in vbs:
                ot = _oid_t(o)
                if v is FIM or ot[:len(bt)] != bt:
                    parar = True
                    break
                out[".".join(map(str, ot[len(bt):]))] = v
                atual = o
            if parar:
                break
        return out


# ---------------------------------------------------------------- agente (laboratório)

def responder(dados: bytes, mib: dict, comunidade: str = "public") -> Optional[bytes]:
    """Responde um pedido usando ``mib`` = {oid_str: valor} (ver valor_codificar)."""
    try:
        r = decodificar(dados)
    except Exception:
        return None
    if r["comunidade"] != comunidade:
        return None
    ordem = sorted(mib, key=_oid_t)
    chaves = [_oid_t(o) for o in ordem]

    def proximo(o: str):
        import bisect
        i = bisect.bisect_right(chaves, _oid_t(o))
        return (ordem[i], mib[ordem[i]]) if i < len(ordem) else (o, FIM)

    resp = []
    if r["pdu"] == GET:
        for o, _t, _v in r["varbinds"]:
            resp.append((o, valor_codificar(mib[o]) if o in mib else tlv(NOSUCHINSTANCE, b"")))
    elif r["pdu"] == GETNEXT:
        for o, _t, _v in r["varbinds"]:
            no, v = proximo(o)
            resp.append((no, valor_codificar(v)))
    elif r["pdu"] == GETBULK:
        rep = max(1, min(r["indice"], 50))
        for o, _t, _v in r["varbinds"]:
            atual = o
            for _ in range(rep):
                no, v = proximo(atual)
                resp.append((no, valor_codificar(v)))
                if v is FIM:
                    break
                atual = no
    else:
        return None
    return mensagem(r["versao"], comunidade, RESPONSE, r["id"], resp)


def mac_para_oid(mac: bytes) -> str:
    return ".".join(str(x) for x in mac)


def octetos_para_texto(v) -> str:
    if isinstance(v, bytes):
        try:
            t = v.decode("utf-8")
            if t.isprintable():
                return t
        except UnicodeDecodeError:
            pass
        return v.hex(":")
    return "" if v is None or v is FIM else str(v)

