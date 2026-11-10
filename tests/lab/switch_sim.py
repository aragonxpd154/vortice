#!/usr/bin/env python3
"""Switch gerenciável simulado para o laboratório do Vórtice.

Roda dentro do namespace do switch e:
  * envia LLDP por cada porta (como um switch gerenciável faz);
  * responde SNMP v2c com IF-MIB e BRIDGE-MIB tirados da bridge Linux de verdade
    (tabela de MAC via `bridge fdb`, contadores via /sys), então a localização
    pela tabela de endereços é testada contra o comportamento real da bridge.

Uso: switch_sim.py --bridge br0 --nome SW-LAB --ip 192.168.77.2 \
        --porta gi1=Gi1/0/1:NOTEBOOK --porta gi5=Gi1/0/5:RADIO [--sem-snmp] [--sem-lldp]
"""

import argparse
import json
import os
import socket
import struct
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
from vortice import snmp  # noqa: E402


def ler(caminho, padrao=""):
    try:
        with open(caminho) as f:
            return f.read().strip()
    except OSError:
        return padrao


def lldp_quadro(src_mac, chassi_mac, nome_porta, alias, nome, descr, ip):
    def tlv(t, v):
        return struct.pack("!H", (t << 9) | len(v)) + v
    corpo = (tlv(1, b"\x04" + chassi_mac) + tlv(2, b"\x05" + nome_porta.encode()) + tlv(3, struct.pack("!H", 120))
             + tlv(4, alias.encode()) + tlv(5, nome.encode()) + tlv(6, descr.encode()))
    if ip:
        corpo += tlv(8, bytes([5, 1]) + socket.inet_aton(ip) + b"\x02" + struct.pack("!I", 1) + b"\x00")
    corpo += tlv(0, b"")
    return bytes.fromhex("0180c200000e") + src_mac + b"\x88\xcc" + corpo


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--bridge", default="br0")
    p.add_argument("--nome", default="SW-LAB")
    p.add_argument("--ip", default="")
    p.add_argument("--porta", action="append", default=[], help="if=NomeExibido:Alias")
    p.add_argument("--sem-snmp", action="store_true")
    p.add_argument("--sem-lldp", action="store_true")
    p.add_argument("--intervalo-lldp", type=float, default=2.0)
    a = p.parse_args()

    portas = {}
    for x in a.porta:
        k, _, v = x.partition("=")
        nome, _, alias = v.partition(":")
        portas[k] = (nome or k, alias)
    descr = "Switch simulado do laboratorio do Vortice"
    chassi = bytes.fromhex(ler(f"/sys/class/net/{a.bridge}/address").replace(":", ""))

    if not a.sem_lldp:
        def lldp_loop():
            socks = {}
            while True:
                for ifn, (nome, alias) in portas.items():
                    try:
                        if ifn not in socks:
                            s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
                            s.bind((ifn, 0))
                            socks[ifn] = s
                        mac = bytes.fromhex(ler(f"/sys/class/net/{ifn}/address").replace(":", ""))
                        socks[ifn].send(lldp_quadro(mac, chassi, nome, alias, a.nome, descr, a.ip))
                    except OSError:
                        socks.pop(ifn, None)
                time.sleep(a.intervalo_lldp)
        threading.Thread(target=lldp_loop, daemon=True).start()

    # contador de broadcast recebido por porta (o veth não separa broadcast de multicast)
    bcast = {ifn: 0 for ifn in portas}

    def contar_broadcast():
        import select
        socks = {}
        for ifn in portas:
            try:
                s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
                s.bind((ifn, 3))
                socks[s] = ifn
            except OSError:
                pass
        while socks:
            prontos, _, _ = select.select(list(socks), [], [], 1.0)
            for s in prontos:
                dados, end = s.recvfrom(64)
                if end[2] != 4 and dados[:6] == b"\xff" * 6:  # entrou pela porta e é broadcast
                    bcast[socks[s]] += 1

    if not a.sem_snmp and a.ip:
        threading.Thread(target=contar_broadcast, daemon=True).start()

    if a.sem_snmp or not a.ip:
        while True:
            time.sleep(3600)

    cache = {"t": 0, "mib": {}}

    def mib():
        if time.monotonic() - cache["t"] < 0.2:
            return cache["mib"]
        m = {"1.3.6.1.2.1.1.1.0": descr, "1.3.6.1.2.1.1.5.0": a.nome,
             "1.3.6.1.2.1.17.2.4.0": ("c32", 0), "1.3.6.1.2.1.17.2.3.0": ("tt", 0)}
        idx_de = {}
        for ifn, (nome, alias) in portas.items():
            i = int(ler(f"/sys/class/net/{ifn}/ifindex", "0") or 0)
            if not i:
                continue
            idx_de[ifn] = i
            m[f"1.3.6.1.2.1.2.2.1.2.{i}"] = ifn
            m[f"1.3.6.1.2.1.31.1.1.1.1.{i}"] = nome
            m[f"1.3.6.1.2.1.31.1.1.1.18.{i}"] = alias
            m[f"1.3.6.1.2.1.31.1.1.1.9.{i}"] = ("c64", bcast.get(ifn, 0))
            m[f"1.3.6.1.2.1.17.1.4.1.2.{i}"] = i
        try:
            fdb = json.loads(subprocess.run(["bridge", "-j", "fdb", "show", "br", a.bridge],
                                            capture_output=True, text=True, timeout=2).stdout or "[]")
        except (OSError, ValueError, subprocess.TimeoutExpired):
            fdb = []
        for e in fdb:
            if "permanent" in (e.get("state") or "") or "self" in (e.get("flags") or []):
                continue
            ifn = e.get("ifname")
            if ifn not in idx_de:
                continue
            oid_mac = ".".join(str(int(x, 16)) for x in e["mac"].split(":"))
            m[f"1.3.6.1.2.1.17.4.3.1.2.{oid_mac}"] = idx_de[ifn]
            m[f"1.3.6.1.2.1.17.4.3.1.3.{oid_mac}"] = 3
        cache.update(t=time.monotonic(), mib=m)
        return m

    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((a.ip, 161))
    while True:
        dados, end = s.recvfrom(65535)
        r = snmp.responder(dados, mib())
        if r:
            s.sendto(r, end)


if __name__ == "__main__":
    main()
