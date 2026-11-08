"""Construtores de quadros para os testes."""

import socket
import struct

from vortice import quadros as Q

NB = bytes.fromhex("00e04c0a3e90")
SW = bytes.fromhex("f8b1560a0b0c")
HOST = bytes.fromhex("a0698606b010")


def eth(dst, src, tipo, carga, vlan=None):
    tag = struct.pack("!HH", 0x8100, vlan) if vlan else b""
    q = dst + src + tag + struct.pack("!H", tipo) + carga
    return q + b"\x00" * max(0, 60 - len(q))


def arp(src, ip, alvo, vlan=None):
    carga = struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1) + src + socket.inet_aton(ip) + b"\x00" * 6 + socket.inet_aton(alvo)
    return eth(Q.BROADCAST, src, 0x0806, carga, vlan)


def bpdu_rstp(bridge_mac, porta, flags=0x3C, raiz_mac=None, prio=32768, tc=False):
    raiz_mac = raiz_mac or bridge_mac
    if tc:
        flags |= 0x01
    corpo = (b"\x00\x00\x02\x02" + bytes([flags]) + struct.pack("!H", prio) + raiz_mac + struct.pack("!I", 0)
             + struct.pack("!H", prio) + bridge_mac + struct.pack("!H", (8 << 12) | porta)
             + struct.pack("!HHHH", 0, 20 * 256, 2 * 256, 15 * 256) + b"\x00")
    llc = b"\x42\x42\x03" + corpo
    q = Q.MAC_STP + bridge_mac[:5] + bytes([porta]) + struct.pack("!H", len(llc)) + llc
    return q + b"\x00" * max(0, 60 - len(q))


def lldp(chassi_mac, porta, nome="SW-TESTE", ip="10.0.0.2", alias=""):
    def tlv(t, v):
        return struct.pack("!H", (t << 9) | len(v)) + v
    corpo = (tlv(1, b"\x04" + chassi_mac) + tlv(2, b"\x05" + porta.encode()) + tlv(3, b"\x00\x78")
             + tlv(4, alias.encode()) + tlv(5, nome.encode())
             + tlv(8, bytes([5, 1]) + socket.inet_aton(ip) + b"\x02\x00\x00\x00\x01\x00") + tlv(0, b""))
    return Q.MAC_LLDP[0] + chassi_mac[:5] + b"\x99" + struct.pack("!H", 0x88CC) + corpo


def cdp(nome, porta, ip):
    def tlv(t, v):
        return struct.pack("!HH", t, 4 + len(v)) + v
    end = struct.pack("!I", 1) + b"\x01\x01\xcc" + struct.pack("!H", 4) + socket.inet_aton(ip)
    corpo = b"\x02\xb4\x00\x00" + tlv(1, nome.encode()) + tlv(2, end) + tlv(3, porta.encode()) + tlv(10, b"\x00\x0a")
    llc = b"\xaa\xaa\x03\x00\x00\x0c\x20\x00" + corpo
    return Q.MAC_CISCO + SW + struct.pack("!H", len(llc)) + llc


class CapturaFalsa:
    def __init__(self):
        self.enviados = []

    def enviar(self, q):
        self.enviados.append(q)
        return True
