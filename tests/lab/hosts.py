#!/usr/bin/env python3
"""Equipamento simulado do laboratório.

Sempre manda ARP de tempos em tempos. Opcionalmente:
  --multicast G        fluxo MPEG-TS (7 pacotes TS por datagrama, CC correto) para o grupo G
  --rtp                o fluxo vai em RTP (payload 33), como SMPTE 2022
  --falha-a-cada N     a cada N s (alinhado ao relógio) o fluxo para 600 ms e o CC pula
  --querier v2|v3      manda consultas gerais IGMP (querier) a cada --querier-intervalo s
  --join G             manda reports IGMP pedindo o grupo G (--join-versao 2|3)
  --tc-a-cada N        manda BPDUs RSTP; nos 4 s iniciais de cada período, com TC ligado

Uso: hosts.py <interface> <ip> [opções]
"""

import argparse
import socket
import struct
import time


def mac_de(ifn):
    with open(f"/sys/class/net/{ifn}/address") as f:
        return bytes.fromhex(f.read().strip().replace(":", ""))


def soma(b):
    if len(b) % 2:
        b += b"\x00"
    s = sum(struct.unpack(f"!{len(b) // 2}H", b))
    s = (s & 0xFFFF) + (s >> 16)
    s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def tag(vlan):
    return struct.pack("!HH", 0x8100, vlan) if vlan else b""


def mac_grupo(grupo):
    g = socket.inet_aton(grupo)
    return bytes([0x01, 0x00, 0x5E, g[1] & 0x7F, g[2], g[3]])


def ip_pacote(src, dst, proto, carga, ttl=16, n=0):
    iph = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(carga), n & 0xFFFF, 0, ttl, proto, 0,
                      socket.inet_aton(src), socket.inet_aton(dst))
    return iph[:10] + struct.pack("!H", soma(iph)) + iph[12:] + carga


def arp(src, ip, alvo, vlan=None):
    return (b"\xff" * 6 + src + tag(vlan) + b"\x08\x06" +
            struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1) + src + socket.inet_aton(ip) + b"\x00" * 6
            + socket.inet_aton(alvo) + b"\x00" * 18)


class Encoder:
    def __init__(self, grupo, rtp):
        self.grupo, self.rtp = grupo, rtp
        self.cc = {0x0000: 0, 0x0100: 0, 0x0101: 0}
        self.seq = 0

    def datagrama(self):
        pkts = b""
        for i in range(7):
            pid = 0x0000 if i == 0 and self.seq % 20 == 0 else (0x0100 if i < 6 else 0x0101)
            cc = self.cc[pid]
            self.cc[pid] = (cc + 1) & 0x0F
            pkts += bytes([0x47, (pid >> 8) & 0x1F, pid & 0xFF, 0x10 | cc]) + bytes(184)
        self.seq += 1
        if self.rtp:
            pkts = struct.pack("!BBHII", 0x80, 33, self.seq & 0xFFFF, (self.seq * 3600) & 0xFFFFFFFF, 0x56545843) + pkts
        return pkts

    def pular_cc(self):
        for pid in self.cc:
            self.cc[pid] = (self.cc[pid] + 3) & 0x0F
        self.seq += 5


def mcast(src, ip, enc, vlan=None):
    carga = enc.datagrama()
    udp = struct.pack("!HHHH", 1234, 1234, 8 + len(carga), 0) + carga
    return mac_grupo(enc.grupo) + src + tag(vlan) + b"\x08\x00" + ip_pacote(ip, enc.grupo, 17, udp, n=enc.seq)


def igmp_consulta(src, ip, versao, vlan=None):
    if versao == 3:
        corpo = struct.pack("!BBH4sBBH", 0x11, 100, 0, b"\x00" * 4, 2, 125, 0)
    else:
        corpo = struct.pack("!BBH4s", 0x11, 100, 0, b"\x00" * 4)
    corpo = corpo[:2] + struct.pack("!H", soma(corpo)) + corpo[4:]
    return mac_grupo("224.0.0.1") + src + tag(vlan) + b"\x08\x00" + ip_pacote(ip, "224.0.0.1", 2, corpo, ttl=1)


def igmp_report(src, ip, grupo, versao, vlan=None):
    if versao == 3:
        reg = struct.pack("!BBH4s", 4, 0, 0, socket.inet_aton(grupo))  # CHANGE_TO_EXCLUDE {} = entrar
        corpo = struct.pack("!BBHHH", 0x22, 0, 0, 0, 1) + reg
        dst = "224.0.0.22"
    else:
        corpo = struct.pack("!BBH4s", 0x16, 0, 0, socket.inet_aton(grupo))
        dst = grupo
    corpo = corpo[:2] + struct.pack("!H", soma(corpo)) + corpo[4:]
    return mac_grupo(dst) + src + tag(vlan) + b"\x08\x00" + ip_pacote(ip, dst, 2, corpo, ttl=1)


def bpdu(src, tc):
    flags = 0x3C | (0x01 if tc else 0)
    bid = struct.pack("!H", 32768) + src
    corpo = (b"\x00\x00\x02\x02" + bytes([flags]) + bid + struct.pack("!I", 0) + bid + struct.pack("!H", 0x8001)
             + struct.pack("!HHHH", 0, 20 * 256, 2 * 256, 15 * 256) + b"\x00")
    llc = b"\x42\x42\x03" + corpo
    q = bytes.fromhex("0180c2000000") + src + struct.pack("!H", len(llc)) + llc
    return q + b"\x00" * max(0, 60 - len(q))


def main():
    p = argparse.ArgumentParser()
    p.add_argument("ifn")
    p.add_argument("ip")
    p.add_argument("--multicast")
    p.add_argument("--rtp", action="store_true")
    p.add_argument("--falha-a-cada", type=float, default=0)
    p.add_argument("--querier", choices=["v2", "v3"])
    p.add_argument("--querier-intervalo", type=float, default=5)
    p.add_argument("--join")
    p.add_argument("--join-versao", type=int, default=2)
    p.add_argument("--tc-a-cada", type=float, default=0)
    p.add_argument("--vlan", type=int)
    a = p.parse_args()
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    s.bind((a.ifn, 0))
    src = mac_de(a.ifn)
    base = a.ip.rsplit(".", 1)[0]
    enc = Encoder(a.multicast, a.rtp) if a.multicast else None
    n = 0
    prox = {"arp": 0.0, "query": 0.0, "join": 0.0, "bpdu": 0.0}
    falhou_no_periodo = None
    while True:
        agora = time.monotonic()
        if agora >= prox["arp"]:
            s.send(arp(src, a.ip, f"{base}.{1 + n % 200}", a.vlan))
            prox["arp"] = agora + 1.0
        if a.querier and agora >= prox["query"]:
            s.send(igmp_consulta(src, a.ip, 3 if a.querier == "v3" else 2, a.vlan))
            prox["query"] = agora + a.querier_intervalo
        if a.join and agora >= prox["join"]:
            s.send(igmp_report(src, a.ip, a.join, a.join_versao, a.vlan))
            prox["join"] = agora + 5
        if a.tc_a_cada and agora >= prox["bpdu"]:
            s.send(bpdu(src, time.time() % a.tc_a_cada < 4))
            prox["bpdu"] = agora + 1.0
        if enc:
            if a.falha_a_cada:
                fase = time.time() % a.falha_a_cada
                periodo = int(time.time() // a.falha_a_cada)
                if 1.0 <= fase < 1.6:
                    if falhou_no_periodo != periodo:
                        falhou_no_periodo = periodo
                        enc.pular_cc()
                    time.sleep(0.01)
                    continue
            s.send(mcast(src, a.ip, enc, a.vlan))
            time.sleep(0.004)  # ~250 datagramas/s ≈ 2,8 Mb/s de TS
        else:
            time.sleep(0.05)
        n += 1


if __name__ == "__main__":
    main()
