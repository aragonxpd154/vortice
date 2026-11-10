import socket
import threading
import unittest
from collections import Counter

from vortice import snmp
from vortice.localizar import AlvoSNMP

MIB = {
    "1.3.6.1.2.1.1.5.0": "SW-BTS",
    "1.3.6.1.2.1.31.1.1.1.1.1": "Gi1/0/1",
    "1.3.6.1.2.1.31.1.1.1.1.2": "Gi1/0/2",
    "1.3.6.1.2.1.31.1.1.1.1.200": "Gi1/0/200",
    "1.3.6.1.2.1.31.1.1.1.9.1": ("c64", 2 ** 40),
    "1.3.6.1.2.1.17.2.4.0": ("c32", 7),
    "1.3.6.1.2.1.2.2.1.8.1": -5,
}


class TestBER(unittest.TestCase):
    def test_oid(self):
        for o in ("1.3.6.1.2.1.17.4.3.1.2.2.86.84.1.2.255", "1.3.6.1.4.1.674.10895.3000.1.2.110.1"):
            self.assertEqual(snmp.oid_decodificar(snmp.oid_codificar(o)[2:]), o)

    def test_responder_get_getnext_bulk(self):
        for pdu, oid, esperado in ((snmp.GET, "1.3.6.1.2.1.1.5.0", b"SW-BTS"),
                                   (snmp.GETNEXT, "1.3.6.1.2.1.31.1.1.1.1", b"Gi1/0/1"),
                                   (snmp.GET, "1.3.6.1.2.1.2.2.1.8.1", -5)):
            m = snmp.mensagem(1, "public", pdu, 9, [(oid, None)])
            r = snmp.decodificar(snmp.responder(m, MIB))
            self.assertEqual(r["varbinds"][0][2], esperado)
        m = snmp.mensagem(1, "public", snmp.GETBULK, 9, [("1.3.6.1.2.1.31.1.1.1.1", None)], 0, 10)
        r = snmp.decodificar(snmp.responder(m, MIB))
        self.assertEqual([v[2] for v in r["varbinds"][:3]], [b"Gi1/0/1", b"Gi1/0/2", b"Gi1/0/200"])

    def test_comunidade_errada(self):
        self.assertIsNone(snmp.responder(snmp.mensagem(1, "x", snmp.GET, 1, [("1.3.6.1.2.1.1.5.0", None)]), MIB))


class TestClienteUDP(unittest.TestCase):
    def setUp(self):
        self.s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.s.bind(("127.0.0.1", 0))
        self.porta = self.s.getsockname()[1]
        self.parar = False

        def servir():
            self.s.settimeout(0.2)
            while not self.parar:
                try:
                    d, e = self.s.recvfrom(65535)
                except socket.timeout:
                    continue
                r = snmp.responder(d, MIB)
                if r:
                    self.s.sendto(r, e)
        self.th = threading.Thread(target=servir, daemon=True)
        self.th.start()

    def tearDown(self):
        self.parar = True
        self.th.join(1)
        self.s.close()

    def test_walk_e_get(self):
        c = snmp.Cliente("127.0.0.1", porta=self.porta, timeout=0.5)
        nomes = c.walk("1.3.6.1.2.1.31.1.1.1.1")
        self.assertEqual(nomes, {"1": b"Gi1/0/1", "2": b"Gi1/0/2", "200": b"Gi1/0/200"})
        self.assertEqual(c.get1("1.3.6.1.2.1.31.1.1.1.9.1"), 2 ** 40)
        self.assertIsNone(c.get1("1.3.6.1.2.1.1.99.0"))

    def test_sem_resposta(self):
        c = snmp.Cliente("127.0.0.1", porta=self.porta, comunidade="errada", timeout=0.2, tentativas=1)
        with self.assertRaises(snmp.ErroSNMP):
            c.get1("1.3.6.1.2.1.1.5.0")


class TestLocalizacao(unittest.TestCase):
    def alvo(self):
        a = AlvoSNMP("10.0.0.2", "public", b"\x02VT\x00\x00\x01", bytes.fromhex("00e04c0a3e90"), [0])
        a.if_nome = {1: "Gi1/0/1", 2: "Gi1/0/2", 5: "Gi1/0/5", 6: "Gi1/0/6"}
        a.if_alias = {5: "RADIO"}
        return a

    def test_loopback_remoto(self):
        a = self.alvo()
        a.real_em = Counter({1: 10})
        a.sonda_em = Counter({5: 10})
        self.assertEqual(a.portas_do_loop(), [5])
        self.assertEqual(a.nome_if(5), "Gi1/0/5 (RADIO)")

    def test_macs_oscilando_apontam_o_cabo(self):
        a = self.alvo()
        a.porta_dica = "Gi1/0/1"
        a.observados = {b"A" * 6: Counter({2: 3, 5: 4, 6: 5}), b"B" * 6: Counter({5: 2, 6: 6})}
        self.assertEqual(sorted(a.portas_do_loop()), [5, 6])

    def test_um_mac_oscilando_nao_aponta_a_porta_de_casa(self):
        a = self.alvo()
        a.porta_dica = "Gi1/0/1"
        a.observados = {b"B" * 6: Counter({6: 9, 2: 2})}  # casa = Gi1/0/2; loop = Gi1/0/5 e Gi1/0/6
        a._bc0, a._t0 = {1: 0, 2: 0, 5: 0, 6: 0}, 0.0
        a._bc1, a._t1 = {1: 40, 2: 50, 5: 6000, 6: 6100}, 10.0
        self.assertEqual(a.portas_do_loop(), [5, 6])
        a._bc1 = {1: 40, 2: 50, 5: 60, 6: 61}
        self.assertEqual(a.portas_do_loop(), [])

    def test_sem_loop(self):
        a = self.alvo()
        a.real_em = Counter({1: 10})
        a.sonda_em = Counter({1: 10})
        self.assertEqual(a.portas_do_loop(), [])

    def test_broadcast_destacado(self):
        a = self.alvo()
        a._bc0, a._t0 = {1: 0, 2: 0, 5: 0, 6: 0}, 0.0
        a._bc1, a._t1 = {1: 40, 2: 50, 5: 6000, 6: 6100}, 10.0
        self.assertEqual([i for i, _ in a.broadcast_destacado()], [6, 5])


if __name__ == "__main__":
    unittest.main()
