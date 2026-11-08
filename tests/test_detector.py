import struct
import unittest

from vortice.detector import Detector
from tests.util import HOST, NB, SW, arp, bpdu_rstp, lldp

MAC = "00:e0:4c:0a:3e:90"


def codigos(det, **kw):
    return [a.codigo for a in det.achados(**kw)]


def alimentar(det, quadros, t0=0.0, passo=0.001, vlan=None):
    t = t0
    for q in quadros:
        det.processar(t, q, 1, vlan)
        t += passo
    return t


class TestSemFalsoPositivo(unittest.TestCase):
    def test_trafego_normal(self):
        det = Detector("eth0", MAC)
        t = 0.0
        for seg in range(10):
            # ARP repetido idêntico a cada 1 s (retransmissão normal) + fluxo multicast tipo TS
            det.processar(t, arp(HOST, "10.0.0.5", "10.0.0.1"), 1, None)
            for n in range(50):
                ts = b"\x01\x00\x5e\x0a\x04\x01" + HOST + b"\x08\x00" + struct.pack("!I", seg * 100 + n) + b"\x47" * 180
                det.processar(t + n * 0.02, ts, 2, None)
            det.processar(t + 0.5, lldp(SW, "Gi1/0/1"), 2, None)
            det.processar(t + 0.6, bpdu_rstp(SW, 1), 2, None)
            t += 1.0
            det.tick(t)
        self.assertEqual(codigos(det), ["SEM_LOOP"])
        self.assertIn("SW-TESTE", det.conexao()[0])

    def test_rajada_de_arp_gratuito_nao_e_loop(self):
        det = Detector("eth0", MAC)
        alimentar(det, [arp(HOST, "10.0.0.5", "10.0.0.5")] * 3, passo=0.1)
        det.tick(1.0)
        self.assertNotIn("L2_LOOP_PASSIVO", codigos(det))


class TestLoops(unittest.TestCase):
    def test_quadros_circulando(self):
        det = Detector("eth0", MAC)
        q = arp(HOST, "10.0.0.5", "10.0.0.1")
        alimentar(det, [q] * 200, passo=0.0005)
        det.tick(1.0)
        a = det.achados()[0]
        self.assertEqual(a.codigo, "L2_LOOP_PASSIVO")
        self.assertEqual(a.gravidade, "crítico")
        self.assertTrue(any("Wellav" in e for e in a.evidencias))

    def test_eco_do_proprio_mac(self):
        det = Detector("eth0", MAC)
        alimentar(det, [arp(NB, "10.0.0.9", "10.0.0.1")])
        det.tick(1.0)
        self.assertIn("ECO_PROPRIO", codigos(det))

    def test_quadro_de_saida_nao_conta(self):
        det = Detector("eth0", MAC)
        for i in range(50):
            det.processar(i * 0.001, arp(NB, "10.0.0.9", "10.0.0.1"), 4, None)
        det.tick(1.0)
        self.assertEqual(codigos(det), ["SEM_LOOP"])

    def test_ponte_entre_vlans(self):
        det = Detector("eth0", MAC)
        for i in range(5):
            q = arp(HOST, "10.0.0.5", f"10.0.0.{i + 1}")
            det.processar(i * 0.1, q, 1, 100)
            det.processar(i * 0.1 + 0.0002, q, 1, 400)
        det.tick(1.0)
        a = [x for x in det.achados() if x.codigo == "L2_PONTE_VLAN"][0]
        self.assertIn("VLAN 100 e VLAN 400", a.titulo)


class TestSTPeLLDP(unittest.TestCase):
    def test_duas_portas_do_mesmo_switch(self):
        det = Detector("eth0", MAC)
        for t in (0.0, 2.0, 4.0):
            det.processar(t, bpdu_rstp(SW, 5), 2, None)
            det.processar(t + 0.01, bpdu_rstp(SW, 7), 2, None)
        det.tick(5.0)
        a = [x for x in det.achados() if x.codigo == "STP_DUAS_PORTAS"][0]
        self.assertIn("8.5", a.onde[0])
        self.assertIn("8.7", a.onde[0])
        self.assertIn("ENCAMINHANDO", a.titulo)

    def test_lldp_duas_portas(self):
        det = Detector("eth0", MAC)
        for t in (0.0, 30.0):
            det.processar(t, lldp(SW, "Gi1/0/5"), 2, None)
            det.processar(t + 0.01, lldp(SW, "Gi1/0/6"), 2, None)
        det.tick(31.0)
        a = [x for x in det.achados() if x.codigo == "L2_VIZINHO_DUAS_PORTAS"][0]
        self.assertIn("Gi1/0/5, Gi1/0/6", a.onde[0])

    def test_mudanca_de_topologia(self):
        det = Detector("eth0", MAC)
        for s in range(10):
            det.processar(float(s), bpdu_rstp(SW, 1, tc=True), 2, None)
            det.tick(s + 1.0)
        self.assertIn("STP_TOPOLOGIA_INSTAVEL", codigos(det))

    def test_varias_raizes(self):
        det = Detector("eth0", MAC)
        outro = bytes.fromhex("001122334455")
        det.processar(0.0, bpdu_rstp(SW, 1), 2, None)
        det.processar(0.1, bpdu_rstp(outro, 2), 2, None)
        det.tick(1.0)
        self.assertIn("STP_VARIAS_RAIZES", codigos(det))


class TestSondaNoDiagnostico(unittest.TestCase):
    def test_loopback_local(self):
        from tests.test_sonda import sondador, voltar
        s, cap = sondador()
        for q in cap.enviados:
            voltar(s, q)
        det = Detector("eth0", MAC)
        det.tick(1.0)
        a = det.achados(sonda=s.res)[0]
        self.assertEqual((a.codigo, a.camada), ("L1_LOOPBACK_LOCAL", "1"))



if __name__ == "__main__":
    unittest.main()
