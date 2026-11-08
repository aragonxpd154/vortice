import unittest

from vortice import quadros as Q
from tests.util import HOST, NB, SW, arp, bpdu_rstp, cdp, lldp


class TestEthernet(unittest.TestCase):
    def test_sem_tag(self):
        e = Q.ethernet(arp(HOST, "10.0.0.5", "10.0.0.1"))
        self.assertTrue(e.broadcast)
        self.assertIsNone(e.vlan)
        self.assertEqual(e.tipo, Q.ETH_ARP)
        self.assertEqual(Q.arp_origem(e), ("a0:69:86:06:b0:10", "10.0.0.5"))

    def test_tag_no_quadro_e_auxdata(self):
        self.assertEqual(Q.ethernet(arp(HOST, "10.0.0.5", "10.0.0.1", vlan=400)).vlan, 400)
        self.assertEqual(Q.ethernet(arp(HOST, "10.0.0.5", "10.0.0.1"), vlan_aux=100).vlan, 100)

    def test_curto(self):
        self.assertIsNone(Q.ethernet(b"\x00" * 10))

    def test_mac(self):
        self.assertEqual(Q.mac_bytes("00-E0-4C-0A-3E-90"), NB)
        self.assertEqual(Q.mac_bytes("00e0.4c0a.3e90"), NB)
        self.assertTrue(Q.mac_local(Q.novo_mac_sonda()))


class TestSTP(unittest.TestCase):
    def test_rstp(self):
        b = Q.bpdu(Q.ethernet(bpdu_rstp(SW, 5, tc=True)))
        self.assertEqual(b.protocolo, "RSTP")
        self.assertEqual(b.porta, "8.5")
        self.assertEqual(b.papel, "designated")
        self.assertTrue(b.encaminhando)
        self.assertTrue(b.tc)
        self.assertEqual(b.bridge_mac, SW)

    def test_tcn(self):
        llc = b"\x42\x42\x03\x00\x00\x00\x80"
        q = Q.MAC_STP + SW + len(llc).to_bytes(2, "big") + llc + b"\x00" * 40
        b = Q.bpdu(Q.ethernet(q))
        self.assertEqual(b.protocolo, "TCN")
        self.assertTrue(b.tc)

    def test_nao_bpdu(self):
        self.assertIsNone(Q.bpdu(Q.ethernet(arp(HOST, "1.1.1.1", "1.1.1.2"))))


class TestVizinhos(unittest.TestCase):
    def test_lldp(self):
        v = Q.lldp(Q.ethernet(lldp(SW, "Gi1/0/12", "SW-BTS-FG", "10.1.1.2", "NOTEBOOK")))
        self.assertEqual((v.chassi, v.porta, v.nome, v.ip_gerencia), ("f8:b1:56:0a:0b:0c", "Gi1/0/12", "SW-BTS-FG", "10.1.1.2"))
        self.assertEqual(v.descricao_porta, "NOTEBOOK")

    def test_cdp(self):
        v = Q.cdp(Q.ethernet(cdp("SW-CISCO", "GigabitEthernet0/3", "10.9.9.9")))
        self.assertEqual((v.nome, v.porta, v.ip_gerencia, v.vlan_nativa), ("SW-CISCO", "GigabitEthernet0/3", "10.9.9.9", 10))


class TestSonda(unittest.TestCase):
    def test_ida_e_volta(self):
        nonce = b"12345678"
        q = Q.construir_sonda(Q.BROADCAST, b"\x02VT\x01\x02\x03", Q.SONDA_BROADCAST, nonce, 7, NB, vlan=400)
        e = Q.ethernet(q)
        self.assertEqual(e.vlan, 400)
        s = Q.sonda(e)
        self.assertEqual((s.tipo, s.nonce, s.seq, s.origem, s.vlan), (Q.SONDA_BROADCAST, nonce, 7, NB, 400))
        self.assertGreaterEqual(len(q), 60)

    def test_outro_ethertype(self):
        self.assertIsNone(Q.sonda(Q.ethernet(arp(HOST, "1.1.1.1", "1.1.1.2"))))


if __name__ == "__main__":
    unittest.main()
