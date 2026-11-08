"""Lógica do motor Windows (Npcap) que dá para testar sem Windows."""

import unittest

from vortice import quadros as Q
from vortice import rede_windows as W
from tests.util import HOST, NB, arp


def captura(filtra_local):
    c = W.Captura.__new__(W.Captura)
    c.mac = NB
    c.filtra_local = filtra_local
    c._injetados = {}
    return c


class TestDirecao(unittest.TestCase):
    def test_trafego_do_proprio_pc_e_saida(self):
        c = captura(True)
        self.assertEqual(c._tipo(arp(NB, "10.0.0.9", "10.0.0.1")), W.PACKET_OUTGOING)
        self.assertEqual(c._tipo(arp(HOST, "10.0.0.5", "10.0.0.1")), 1)

    def test_espelho_que_volta_conta_como_retorno(self):
        c = captura(True)
        q = Q.construir_sonda(NB, NB, Q.SONDA_ESPELHO, b"n" * 8, 1, NB)
        self.assertEqual(c._tipo(q), 0)

    def test_sem_nocapture_local_descarta_so_o_eco_local(self):
        c = captura(False)
        q = Q.construir_sonda(Q.BROADCAST, b"\x02VT\x00\x00\x01", Q.SONDA_BROADCAST, b"n" * 8, 1, NB)
        c.filtra_local = False
        c._injetados[q] = 1  # o que enviar() registra
        self.assertEqual(c._tipo(q), W.PACKET_OUTGOING)  # 1ª cópia = eco local do Npcap
        self.assertEqual(c._tipo(q), 1)                   # 2ª cópia = voltou da rede


class TestNomes(unittest.TestCase):
    def test_guid(self):
        self.assertEqual(W._guid(r"\Device\NPF_{ab-12}"), "{AB-12}")


if __name__ == "__main__":
    unittest.main()
