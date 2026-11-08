#!/usr/bin/env python3
"""Equipamento simulado: manda ARP de tempos em tempos (e, se pedido, um fluxo multicast
parecido com TS), para haver tráfego "normal" no laboratório.

Uso: hosts.py <interface> <ip> [--multicast 239.1.1.1] [--vlan N]
"""

import argparse
import socket
import struct
import time


def mac_de(ifn):
    with open(f"/sys/class/net/{ifn}/address") as f:
        return bytes.fromhex(f.read().strip().replace(":", ""))


def arp(src, ip, alvo, vlan=None):
    tag = struct.pack("!HH", 0x8100, vlan) if vlan else b""
    return (b"\xff" * 6 + src + tag + b"\x08\x06" +
            struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1) + src + socket.inet_aton(ip) + b"\x00" * 6 + socket.inet_aton(alvo)
            + b"\x00" * 18)


def mcast(src, ip, grupo, n, vlan=None):
    tag = struct.pack("!HH", 0x8100, vlan) if vlan else b""
    g = socket.inet_aton(grupo)
    dst = bytes([0x01, 0x00, 0x5E, g[1] & 0x7F, g[2], g[3]])
    carga = b"\x47" + struct.pack("!I", n) + b"\xff" * 183  # "pacote TS" com contador
    udp = struct.pack("!HHHH", 1234, 1234, 8 + len(carga), 0) + carga
    iph = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), n & 0xFFFF, 0, 16, 17, 0, socket.inet_aton(ip), g)
    soma = sum(struct.unpack("!10H", iph))
    soma = (soma & 0xFFFF) + (soma >> 16)
    soma = (soma & 0xFFFF) + (soma >> 16)
    iph = iph[:10] + struct.pack("!H", ~soma & 0xFFFF) + iph[12:]
    return dst + src + tag + b"\x08\x00" + iph + udp


def main():
    p = argparse.ArgumentParser()
    p.add_argument("ifn")
    p.add_argument("ip")
    p.add_argument("--multicast")
    p.add_argument("--vlan", type=int)
    a = p.parse_args()
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    s.bind((a.ifn, 0))
    src = mac_de(a.ifn)
    base = a.ip.rsplit(".", 1)[0]
    n = 0
    prox_arp = 0.0
    while True:
        agora = time.monotonic()
        if agora >= prox_arp:
            s.send(arp(src, a.ip, f"{base}.{1 + n % 200}", a.vlan))
            prox_arp = agora + 1.0
        if a.multicast:
            s.send(mcast(src, a.ip, a.multicast, n, a.vlan))
            time.sleep(0.02)  # ~50 pacotes/s
        else:
            time.sleep(0.2)
        n += 1


if __name__ == "__main__":
    main()
