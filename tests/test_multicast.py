import importlib.util
import struct
import unittest
from pathlib import Path

from vortice import multicast as M
from vortice import quadros as Q
from vortice.detector import Detector
from tests.util import bpdu_rstp

_spec = importlib.util.spec_from_file_location("hosts_lab", Path(__file__).parent / "lab" / "hosts.py")
H = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(H)

MAC = "00:e0:4c:0a:3e:90"
ENC = bytes.fromhex("a0698606b010")
SWQ = bytes.fromhex("f8b1560a0b0c")


def codigos(det):
    return [a.codigo for a in det.achados()]


def igmp_bruto(eth_bytes):
    e = Q.ethernet(eth_bytes)
    ip = M.ipv4(e.carga)
    return M.igmp(ip.carga)


class TestIGMP(unittest.TestCase):
    def test_consultas(self):
        g = igmp_bruto(H.igmp_consulta(SWQ, "10.0.0.1", 2))
        self.assertEqual((g.tipo, g.versao, g.grupo, g.max_resp), ("consulta", 2, "0.0.0.0", 10.0))
        g = igmp_bruto(H.igmp_consulta(SWQ, "10.0.0.1", 3))
        self.assertEqual((g.tipo, g.versao, g.qqic), ("consulta", 3, 125))

    def test_reports_e_leave(self):
        g = igmp_bruto(H.igmp_report(ENC, "10.0.0.5", "239.1.1.1", 2))
        self.assertEqual((g.tipo, g.versao, g.grupo), ("report", 2, "239.1.1.1"))
        g = igmp_bruto(H.igmp_report(ENC, "10.0.0.5", "239.1.1.1", 3))
        self.assertEqual((g.tipo, g.versao, g.registros), ("report", 3, [(4, "239.1.1.1", [])]))
        leave_v2 = struct.pack("!BBH4s", 0x17, 0, 0, bytes([239, 1, 1, 1]))
        self.assertEqual(M.igmp(leave_v2).tipo, "leave")
        leave_v3 = struct.pack("!BBHHH", 0x22, 0, 0, 0, 1) + struct.pack("!BBH4s", 3, 0, 0, bytes([239, 1, 1, 1]))
        self.assertEqual(M.igmp(leave_v3).tipo, "leave")

    def test_codigo_v3(self):
        self.assertEqual(M._codigo_v3(100), 100)
        self.assertEqual(M._codigo_v3(0x80), 128)
        self.assertEqual(M._codigo_v3(0xFF), 31744)


def alimentar_ts(det, t0=0.0, n=400, passo=0.004, rtp=False, falhas=(), grupo="239.10.4.1", vlan=None):
    """Fluxo TS do encoder; ``falhas`` = índices onde o fluxo para 0,6 s e o CC pula."""
    enc = H.Encoder(grupo, rtp)
    t = t0
    for i in range(n):
        if i in falhas:
            enc.pular_cc()
            t += 0.6
        det.processar(t, H.mcast(ENC, "192.168.77.21", enc, vlan), 2, None)
        t += passo
    return t


class TestFluxos(unittest.TestCase):
    def test_ts_limpo(self):
        det = Detector("eth0", MAC)
        alimentar_ts(det)
        f = list(det.mc.fluxos.values())[0]
        self.assertEqual((f.tipo, f.total_cc, f.interrupcoes), ("TS", 0, []))
        self.assertGreater(f.mbps(), 2)

    def test_rtp_ts_com_falha(self):
        det = Detector("eth0", MAC)
        alimentar_ts(det, rtp=True, falhas=(200,))
        f = list(det.mc.fluxos.values())[0]
        self.assertEqual(f.tipo, "RTP/TS")
        self.assertEqual(len(f.interrupcoes), 1)
        self.assertGreaterEqual(f.total_cc, 3)
        self.assertEqual(f.perdas_rtp, 5)

    def test_cc_duplicado_e_descontinuidade_nao_sao_erro(self):
        det = Detector("eth0", MAC)
        mc = det.mc

        def ts(cc, adapt=False, desc=False):
            if adapt:
                return bytes([0x47, 0x01, 0x00, 0x30 | cc, 1, 0x80 if desc else 0]) + bytes(182)
            return bytes([0x47, 0x01, 0x00, 0x10 | cc]) + bytes(184)
        f = M.Fluxo(0, "239.1.1.1", "1.1.1.1", 1, ENC, 0, 0, pacotes=1, tipo="TS")
        mc._conteudo(f, ts(0) + ts(1) + ts(1) + ts(2), 0.1)
        self.assertEqual(f.total_cc, 0)
        mc._conteudo(f, ts(9, adapt=True, desc=True), 0.2)
        self.assertEqual(f.total_cc, 0)
        mc._conteudo(f, ts(5), 0.3)
        self.assertEqual(f.total_cc, 1)

    def test_fluxo_pedido_pelo_notebook_nao_e_inundacao(self):
        det = Detector("eth0", MAC)
        det.mc.grupos_do_host = {"239.10.4.1"}
        alimentar_ts(det)
        det.tick(2.0)
        self.assertNotIn("MCAST_INUNDADO", codigos(det))
        det2 = Detector("eth0", MAC)
        alimentar_ts(det2)
        det2.tick(2.0)
        self.assertIn("MCAST_INUNDADO", codigos(det2))

    def test_copias_2022_7_nao_sao_loop(self):
        det = Detector("eth0", MAC)
        enc = H.Encoder("239.10.4.1", True)
        t = 0.0
        for _ in range(300):
            q = H.mcast(ENC, "192.168.77.21", enc)
            det.processar(t, q, 2, None)
            det.processar(t + 0.0001, q, 2, None)  # cópia idêntica do outro caminho
            t += 0.004
        det.tick(t)
        self.assertNotIn("L2_LOOP_PASSIVO", codigos(det))


class TestDiagnostico(unittest.TestCase):
    def test_tc_derruba_o_ts(self):
        det = Detector("eth0", MAC)
        det.mc.grupos_do_host = {"239.10.4.1"}
        det.processar(1.0, bpdu_rstp(SWQ, 1, tc=True), 2, None)
        det.processar(2.0, bpdu_rstp(SWQ, 1, tc=True), 2, None)
        alimentar_ts(det, t0=1.2, n=800, rtp=True, falhas=(300,))
        for s in range(1, 6):
            det.tick(float(s))
        a = det.achados()[0]
        self.assertEqual((a.codigo, a.gravidade), ("MCAST_IMPACTO_REDE", "crítico"))
        self.assertTrue(any("8.1" in x for x in a.onde))
        self.assertNotIn("MCAST_FLUXO_COM_FALHAS", codigos(det))

    def test_falha_sem_tc(self):
        det = Detector("eth0", MAC)
        det.mc.grupos_do_host = {"239.10.4.1"}
        alimentar_ts(det, n=800, falhas=(300,))
        det.tick(4.0)
        self.assertIn("MCAST_FLUXO_COM_FALHAS", codigos(det))
        self.assertNotIn("MCAST_IMPACTO_REDE", codigos(det))

    def test_queriers(self):
        det = Detector("eth0", MAC)
        outro = bytes.fromhex("0090b9123456")
        for t in (0.0, 5.0, 10.0):
            det.processar(t, H.igmp_consulta(SWQ, "192.168.77.22", 2), 2, None)
            det.processar(t + 0.1, H.igmp_consulta(outro, "192.168.77.23", 3), 2, None)
        det.processar(1.0, H.igmp_report(ENC, "192.168.77.21", "239.10.4.1", 2), 2, None)
        det.tick(11.0)
        c = codigos(det)
        self.assertIn("IGMP_VARIOS_QUERIERS", c)
        self.assertIn("IGMP_VERSOES_MISTURADAS", c)
        self.assertTrue(any("~5 s" in x for x in det.secao_multicast()))
        self.assertTrue(any("239.10.4.1 ← 192.168.77.21" in x for x in det.secao_multicast()))

    def test_querier_zero_e_ssm_sem_v3(self):
        det = Detector("eth0", MAC)
        det.processar(0.0, H.igmp_consulta(SWQ, "0.0.0.0", 2), 2, None)
        reg = struct.pack("!BBH4s4s", 1, 0, 1, bytes([232, 1, 1, 1]), bytes([10, 0, 0, 9]))
        corpo = struct.pack("!BBHHH", 0x22, 0, 0, 0, 1) + reg
        q = H.mac_grupo("224.0.0.22") + ENC + b"\x08\x00" + H.ip_pacote("10.0.0.5", "224.0.0.22", 2, corpo, ttl=1)
        det.processar(1.0, q, 2, None)
        det.tick(2.0)
        c = codigos(det)
        self.assertIn("IGMP_QUERIER_ZERO", c)
        self.assertIn("IGMP_SSM_SEM_V3", c)

    def test_sem_querier_so_com_captura_longa(self):
        curto = Detector("eth0", MAC)
        curto.processar(1.0, H.igmp_report(ENC, "10.0.0.5", "239.1.1.1", 2), 2, None)
        for s in range(20):
            curto.tick(float(s))
        self.assertNotIn("IGMP_SEM_QUERIER", codigos(curto))
        self.assertTrue(any("-t 130" in x for x in curto.secao_multicast()))
        longo = Detector("eth0", MAC)
        longo.processar(1.0, H.igmp_report(ENC, "10.0.0.5", "239.1.1.1", 2), 2, None)
        for s in range(135):
            longo.tick(float(s))
        self.assertIn("IGMP_SEM_QUERIER", codigos(longo))


if __name__ == "__main__":
    unittest.main()
