#!/usr/bin/env python3
"""Porta tronco 802.1Q em espaço de usuário (para kernels sem vlan_filtering/8021q).

Liga a porta do notebook (quadros com tag) a uma bridge por VLAN (quadros sem tag):
  tronco.py <porta-tronco> <vlan>=<porta-da-bridge> [<vlan>=<porta> ...]
"""

import select
import socket
import struct
import sys

SOL_PACKET, PACKET_AUXDATA, AUX = 263, 8, struct.Struct("IIIHHHH")


def abrir(ifn):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    s.bind((ifn, 3))
    s.setsockopt(SOL_PACKET, PACKET_AUXDATA, 1)
    return s


def main():
    tronco = abrir(sys.argv[1])
    por_vlan, vlan_de = {}, {}
    for arg in sys.argv[2:]:
        v, ifn = arg.split("=")
        s = abrir(ifn)
        por_vlan[int(v)] = s
        vlan_de[s.fileno()] = int(v)
    socks = [tronco] + list(por_vlan.values())
    while True:
        prontos, _, _ = select.select(socks, [], [])
        for s in prontos:
            dados, anc, _f, end = s.recvmsg(65535, socket.CMSG_SPACE(AUX.size))
            if end[2] == 4:  # saída
                continue
            vlan = None
            for nivel, tipo, val in anc:
                if nivel == SOL_PACKET and tipo == PACKET_AUXDATA:
                    st, *_r, tci, _tpid = AUX.unpack_from(val)
                    if st & (1 << 4):
                        vlan = tci & 0xFFF
            if s is tronco:
                if vlan is None and dados[12:14] == b"\x81\x00":
                    vlan = struct.unpack_from("!H", dados, 14)[0] & 0xFFF
                    dados = dados[:12] + dados[16:]
                if vlan in por_vlan:
                    por_vlan[vlan].send(dados)
            else:
                v = vlan_de[s.fileno()]
                tronco.send(dados[:12] + struct.pack("!HH", 0x8100, v) + dados[12:])


if __name__ == "__main__":
    main()
