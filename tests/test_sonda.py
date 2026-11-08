import unittest

from vortice import quadros as Q
from vortice.sonda import Sondador
from tests.util import CapturaFalsa

MAC = "00:e0:4c:0a:3e:90"


def sondador(vlans=None, rodadas=3):
    cap = CapturaFalsa()
    s = Sondador(cap, MAC, vlans)
    for _ in range(rodadas):
        s.rodada()
    return s, cap


def voltar(s, quadro, atraso=0.0001, vlan_vista=None):
    e = Q.ethernet(quadro)
    so = Q.sonda(e)
    t = s._envio[(so.tipo, so.vlan, so.seq)] + atraso
    return s.registrar(so, t, vlan_vista if vlan_vista is not None else e.vlan)


def broadcasts(cap):
    return [q for q in cap.enviados if q[:6] == Q.BROADCAST]


def espelhos(cap):
    return [q for q in cap.enviados if q[:6] != Q.BROADCAST]


class TestClassificacao(unittest.TestCase):
    def test_nenhum(self):
        s, _ = sondador()
        self.assertEqual(s.res.classificar(0), "nenhum")

    def test_loopback_no_proprio_cabo(self):
        s, cap = sondador()
        for q in cap.enviados:  # um refletor devolve tudo, uma vez
            voltar(s, q)
        self.assertEqual(s.res.classificar(0), "l1_proprio")
        self.assertEqual(s.res.resumo_vlan(0)["espelho_voltou"], 3)

    def test_loopback_em_outra_porta(self):
        s, cap = sondador()
        for q in broadcasts(cap):  # o switch devolve só o broadcast, uma vez
            voltar(s, q, atraso=0.0004)
        self.assertEqual(s.res.classificar(0), "l1_remoto")
        self.assertAlmostEqual(s.res.resumo_vlan(0)["latencia_ms"], 0.4, places=2)

    def test_loop_camada2(self):
        s, cap = sondador()
        for q in broadcasts(cap):
            for i in range(30):
                voltar(s, q, atraso=0.0005 * (i + 1))
        self.assertEqual(s.res.classificar(0), "l2")
        self.assertEqual(s.res.resumo_vlan(0)["copias_max"], 30)

    def test_copia_tardia_e_camada2(self):
        s, cap = sondador(rodadas=1)
        voltar(s, broadcasts(cap)[0], atraso=0.3)
        self.assertEqual(s.res.classificar(0), "l2")

    def test_ponte_entre_vlans(self):
        s, cap = sondador(vlans=[100, 400], rodadas=1)
        q100 = [q for q in broadcasts(cap) if Q.ethernet(q).vlan == 100][0]
        voltar(s, q100, vlan_vista=400)
        self.assertEqual(s.res.vlans_cruzadas, {(100, 400): 1})
        self.assertEqual(s.res.classificar(100), "nenhum")

    def test_sonda_de_outro_vortice(self):
        s, _ = sondador(rodadas=1)
        outro, cap2 = sondador(rodadas=1)
        e = Q.ethernet(cap2.enviados[0])
        self.assertFalse(s.registrar(Q.sonda(e), 0.0, None))
        self.assertEqual(s.res.estrangeiras, 1)

    def test_quadros_enviados(self):
        s, cap = sondador(vlans=[0, 400], rodadas=2)
        self.assertEqual(len(cap.enviados), 8)
        self.assertTrue(all(Q.ethernet(q).tipo == Q.ETH_SONDA for q in cap.enviados))
        self.assertTrue(all(q[6:12] == s.mac_sonda for q in broadcasts(cap)))
        self.assertTrue(all(q[0:6] == q[6:12] == Q.mac_bytes(MAC) for q in espelhos(cap)))


if __name__ == "__main__":
    unittest.main()
