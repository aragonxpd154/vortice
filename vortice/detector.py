"""Análise passiva do tráfego e consolidação do diagnóstico.

Sinais observados:

* quadros idênticos que reaparecem em menos de 1 s (um loop faz o mesmo quadro
  passar várias vezes; tráfego normal quase nunca repete bytes idênticos tão rápido);
* o mesmo quadro aparecendo em duas VLANs (ponte entre VLANs);
* quadros com o MAC do próprio notebook chegando de fora (eco);
* BPDUs STP/RSTP/MSTP/PVST+: duas portas do mesmo switch no mesmo segmento,
  mudanças de topologia (TC), mais de uma raiz;
* LLDP/CDP: identifica o switch/porta onde o notebook está e acusa quando duas
  portas do mesmo equipamento chegam ao mesmo segmento;
* taxa de broadcast, oscilação do link (carrier_changes) e descarte do kernel.
"""

from __future__ import annotations

import socket
import time
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from typing import Optional

from . import quadros as Q
from .multicast import JANELA_CORRELACAO_S, INTERVALO_PADRAO_QUERY_S, AnaliseMulticast
from .oui import fabricante

JANELA_S = 1.0          # janela para considerar um quadro "repetido"
LIMIAR_REPETICOES = 5   # o mesmo quadro >= 5x em 1 s = circulando
GRAVIDADES = {"crítico": 0, "alto": 1, "médio": 2, "info": 3}


@dataclass
class Achado:
    codigo: str
    camada: str
    gravidade: str
    titulo: str
    onde: list = field(default_factory=list)
    evidencias: list = field(default_factory=list)
    acao: list = field(default_factory=list)

    def dict(self) -> dict:
        return asdict(self)


class Detector:
    def __init__(self, interface: str, mac_real: str, limiar_broadcast: int = 300):
        # interface = nome exibido (no Windows, o apelido "Ethernet 2")
        self.iface = interface
        self.mac_real = Q.mac_bytes(mac_real)
        self.mac_sonda: Optional[bytes] = None
        self.limiar_bcast = limiar_broadcast
        self.inicio = time.monotonic()
        self.trocas_link_ini: Optional[int] = None
        self.trocas_link_fim: Optional[int] = None

        # contadores do segundo atual e histórico
        self._seg = Counter()
        self.segundos: list[dict] = []
        self.total = Counter()
        self.bcast_por_origem = Counter()

        # repetição de quadros
        self._janela: dict = {}   # hash -> [t0, n, {vlan: n}, src, descr]
        self.repetidos = 0        # cópias extras de quadros circulando
        self.circulando: dict = defaultdict(lambda: {"copias": 0, "vlans": set(), "tipos": set()})
        self.pontes_vlan: Counter = Counter()  # (vlan_a, vlan_b) -> nº de quadros vistos nas duas
        self.pontes_origens: dict = defaultdict(Counter)  # (vlan_a, vlan_b) -> {MAC de origem: n}
        self.eco_proprio = 0

        # identificação
        self.ip_de: dict = {}
        self.vlans_vistas: Counter = Counter()

        # STP
        self.stp: dict = {}                      # (bridge, porta, vlan) -> info
        self.raizes: dict = defaultdict(set)     # vlan -> {raiz}
        self.tcn_de: Counter = Counter()         # src -> nº de TCN
        self._segundos_com_tc: set = set()

        # LLDP/CDP
        self.vizinhos: dict = {}                 # (proto, chassi, porta) -> {viz, n, t}

        # multicast/IGMP
        self.mc = AnaliseMulticast(self.inicio, self.mac_real)

    # ------------------------------------------------------------ entrada

    def processar(self, t: float, dados: bytes, tipo_pacote: int, vlan_aux: Optional[int], eth=None) -> Optional[Q.Ethernet]:
        eth = eth or Q.ethernet(dados, vlan_aux)
        if eth is None:
            return None
        if tipo_pacote == 4:  # quadro que o próprio notebook transmitiu
            self.total["saida"] += 1
            return eth
        self._seg["total"] += 1
        self.total["total"] += 1
        vlan = eth.vlan or 0
        self.vlans_vistas[vlan] += 1
        if eth.broadcast:
            self._seg["bcast"] += 1
            self.total["bcast"] += 1
            self.bcast_por_origem[eth.src] += 1
        elif eth.multicast:
            self._seg["mcast"] += 1
            self.total["mcast"] += 1

        if eth.tipo == Q.ETH_SONDA:
            return eth  # sondas são tratadas pelo Sondador

        if eth.src == self.mac_real:
            self.eco_proprio += 1
            self._seg["eco"] += 1

        if eth.tipo == 0x0800 and eth.dst[0] & 0x01:
            self.mc.processar(t, eth)

        a = Q.arp_origem(eth)
        if a and a[1] != "0.0.0.0":
            self.ip_de[eth.src] = a[1]

        descr = None
        if eth.dst in (Q.MAC_STP, Q.MAC_PVST) or eth.snap == (0x00000C, 0x010B):
            b = Q.bpdu(eth)
            if b:
                descr = self._bpdu(t, eth, b)
        if eth.tipo == Q.ETH_LLDP:
            v = Q.lldp(eth)
            if v:
                descr = self._vizinho(t, v)
        elif eth.snap == (0x00000C, 0x2000):
            v = Q.cdp(eth)
            if v:
                descr = self._vizinho(t, v)

        self._repeticao(t, dados, eth, vlan, descr)
        return eth

    def _repeticao(self, t: float, dados: bytes, eth: Q.Ethernet, vlan: int, descr: Optional[str]) -> None:
        # a tag 802.1Q já foi retirada pelo kernel; se ainda estiver no quadro, tira aqui
        corpo = dados[:12] + dados[16:] if len(dados) > 16 and dados[12:14] == b"\x81\x00" else dados
        h = hash(corpo)
        e = self._janela.get(h)
        if e is None or t - e[0] > JANELA_S:
            self._janela[h] = [t, 1, {vlan: 1}, eth.src, descr or _descrever(eth)]
            return
        e[1] += 1
        e[2][vlan] = e[2].get(vlan, 0) + 1
        if len(e[2]) >= 2 and e[2][vlan] == 1:
            vs = sorted(e[2])
            for i in range(len(vs)):
                for j in range(i + 1, len(vs)):
                    if vlan in (vs[i], vs[j]):
                        self.pontes_vlan[(vs[i], vs[j])] += 1
                        self.pontes_origens[(vs[i], vs[j])][e[3]] += 1
        if e[1] >= LIMIAR_REPETICOES:
            extra = 1 if e[1] > LIMIAR_REPETICOES else LIMIAR_REPETICOES - 1
            self.repetidos += extra
            self._seg["dup"] += extra
            c = self.circulando[e[3]]
            c["copias"] += extra
            c["vlans"].add(vlan)
            c["tipos"].add(e[4])

    def _bpdu(self, t: float, eth: Q.Ethernet, b: Q.BPDU) -> str:
        vlan = b.vlan_pvst if b.vlan_pvst is not None else (eth.vlan or 0)
        if b.protocolo == "TCN":
            self.tcn_de[eth.src] += 1
            self._segundos_com_tc.add(int(t - self.inicio))
            return f"BPDU TCN de {Q.mac_str(eth.src)}"
        k = (b.bridge, b.porta, vlan)
        i = self.stp.get(k)
        if i is None:
            i = self.stp[k] = {"bpdu": b, "n": 0, "tc": 0, "t0": t, "t": t, "papeis": set(),
                               "encaminhando": False, "mac_origem": eth.src, "vlan": vlan}
        i["n"] += 1
        i["t"] = t
        i["bpdu"] = b
        i["papeis"].add(b.papel)
        if b.encaminhando:
            i["encaminhando"] = True
        if b.tc:
            i["tc"] += 1
            self._segundos_com_tc.add(int(t - self.inicio))
        self.raizes[vlan].add(b.raiz)
        return f"BPDU {b.protocolo} do switch {b.bridge} porta {b.porta}"

    def _vizinho(self, t: float, v: Q.Vizinho) -> str:
        k = (v.protocolo, v.chassi, v.porta)
        i = self.vizinhos.get(k)
        if i is None:
            i = self.vizinhos[k] = {"viz": v, "n": 0, "t0": t}
        i["n"] += 1
        i["t"] = t
        i["viz"] = v
        return f"{v.protocolo} de {v.rotulo} porta {v.porta}"

    def tick(self, t: float, kernel: Optional[tuple] = None) -> dict:
        """Fecha o segundo atual. ``kernel`` = (recebidos, descartados) acumulados."""
        s = dict(self._seg)
        s["t"] = round(t - self.inicio, 1)
        if kernel:
            s["kernel"], s["descartes"] = kernel
        self.segundos.append(s)
        self._seg = Counter()
        lim = t - JANELA_S
        if len(self._janela) > 2000 or self.segundos and len(self.segundos) % 2 == 0:
            self._janela = {h: e for h, e in self._janela.items() if e[0] >= lim}
        return s

    # ------------------------------------------------------------ leitura

    def taxa(self, chave: str) -> tuple[float, float]:
        """(média, pico) por segundo de um contador."""
        v = [s.get(chave, 0) for s in self.segundos] or [0]
        return sum(v) / len(v), max(v)

    def taxa_kernel(self) -> tuple[float, float]:
        ks = [s["kernel"] for s in self.segundos if "kernel" in s]
        if len(ks) < 2:
            return self.taxa("total")
        d = [b - a for a, b in zip(ks, ks[1:])]
        return sum(d) / len(d), max(d)

    def rotulo_mac(self, mac: bytes) -> str:
        txt = Q.mac_str(mac)
        extras = []
        if mac == self.mac_real:
            extras.append("este notebook")
        elif self.mac_sonda and mac == self.mac_sonda:
            extras.append("sonda do Vórtice")
        else:
            ip = self.ip_de.get(mac)
            if ip:
                extras.append(ip)
            fab = fabricante(mac)
            if fab:
                extras.append(fab)
            nome = self._nome_por_mac(mac)
            if nome:
                extras.append(nome)
        return f"{txt} ({', '.join(extras)})" if extras else txt

    def equipamento(self, ip: str, mac: bytes) -> str:
        """'192.168.0.5 (aa:bb:..., Fabricante, nome LLDP)'."""
        extras = [Q.mac_str(mac)] + [x for x in (fabricante(mac), self._nome_por_mac(mac)) if x]
        return f"{ip} ({', '.join(extras)})"

    def _nome_por_mac(self, mac: bytes) -> str:
        m = Q.mac_str(mac)
        for i in self.vizinhos.values():
            v = i["viz"]
            if v.chassi == m:
                return v.rotulo
        return ""

    def nome_bridge(self, bridge_mac: bytes) -> str:
        nome = self._nome_por_mac(bridge_mac)
        fab = fabricante(bridge_mac)
        partes = [p for p in (nome, fab) if p]
        return f"{Q.mac_str(bridge_mac)} ({', '.join(partes)})" if partes else Q.mac_str(bridge_mac)

    def conexao(self) -> list[str]:
        """Onde o notebook está plugado, pelo que os vizinhos anunciam."""
        linhas = []
        for (proto, _c, porta), i in sorted(self.vizinhos.items(), key=lambda x: -x[1]["n"]):
            v = i["viz"]
            txt = f"{proto}: {v.rotulo} — porta {porta or '?'}"
            if v.descricao_porta and v.descricao_porta != porta:
                txt += f" ({v.descricao_porta})"
            if v.ip_gerencia:
                txt += f" — gerência {v.ip_gerencia}"
            if v.vlan_nativa:
                txt += f" — VLAN nativa {v.vlan_nativa}"
            linhas.append(txt)
        designados = {}
        for (bridge, porta, vlan), i in self.stp.items():
            b = i["bpdu"]
            designados.setdefault(vlan, []).append((i["n"], b, porta))
        for vlan, lst in sorted(designados.items()):
            lst.sort(key=lambda x: -x[0])
            _n, b, porta = lst[0]
            vl = f" VLAN {vlan}" if vlan else ""
            linhas.append(f"STP{vl}: segmento servido pelo switch {self.nome_bridge(b.bridge_mac)} "
                          f"porta {porta} ({b.protocolo}); raiz {b.raiz}, custo {b.custo}")
        vlans = [v for v in self.vlans_vistas if v]
        if vlans:
            linhas.append("VLANs com tag vistas nesta porta: " + ", ".join(str(v) for v in sorted(vlans)))
        return linhas

    # ------------------------------------------------------------ diagnóstico

    def achados(self, sonda=None, snmp=None) -> list[Achado]:
        out: list[Achado] = []
        dur = max(1, len(self.segundos))
        loc_snmp1 = snmp.locais_do_loop(False, self.rotulo_mac) if snmp else []
        loc_snmp2 = snmp.locais_do_loop(True, self.rotulo_mac) if snmp else []
        loc_snmp = loc_snmp1
        sem_local = (["Os switches consultados não mostraram a porta do loop; consulte também os switches vizinhos (--snmp)"]
                     if snmp else ["Rode com --snmp <IP dos switches> (ou --snmp auto) para apontar a porta do loop"])
        loc_passiva = self._locais_passivos()
        fontes = self._fontes_circulando()

        # --- sondas ---------------------------------------------------
        if sonda is not None:
            for vlan in sonda.vlans:
                r = sonda.resumo_vlan(vlan)
                cls = sonda.classificar(vlan)
                vl = f"VLAN {vlan}" if vlan else "VLAN da porta, sem tag"
                if cls == "l1_proprio":
                    out.append(Achado(
                        "L1_LOOPBACK_LOCAL", "1", "crítico",
                        "Loopback físico no próprio enlace do notebook",
                        [f"Interface {self.iface}: o cabo/porta ligado a ela devolve tudo o que o notebook transmite"],
                        [f"Quadro unicast para o próprio MAC voltou em {r['espelho_lat_ms']} ms ({r['espelho_voltou']}/{r['sondas']} sondas)",
                         f"Broadcast voltou exatamente 1 vez por sonda ({vl}) — nenhum switch faz isso",
                         *([f"{self.eco_proprio} quadros do próprio notebook chegaram de volta durante a captura"] if self.eco_proprio else [])],
                        ["Verifique o patch cord/fibra: par TX/RX ligado em si mesmo (fibra em \"U\") ou plugue de loop esquecido",
                         "Verifique se o conversor de mídia, SFP ou rádio do outro lado está em modo loopback/teste",
                         "Na porta do switch, confira se não há loopback interno configurado",
                         "Troque o cabo e repita o teste; se sumir, o loop estava no cabo"]))
                elif cls == "l1_remoto":
                    onde = loc_snmp or ["Uma porta da mesma VLAN cujo enlace devolve o que recebe "
                                        "(rádio, conversor de mídia, E1/STM-1 em loop, porta em teste)"]
                    out.append(Achado(
                        "L1_LOOPBACK_REMOTO", "1", "alto",
                        f"Loopback físico em outra porta do domínio ({vl})",
                        onde,
                        [f"Cada broadcast de teste voltou exatamente 1 vez, em {r['latencia_ms']} ms ({r['voltaram']}/{r['sondas']} sondas)",
                         "O quadro unicast para o próprio notebook NÃO voltou: o seu cabo está bom",
                         "Padrão típico: o switch envia o quadro por uma porta, o enlace dessa porta o devolve, "
                         "e o switch o repassa às demais portas (inclusive a sua)"],
                        ["Rode com --snmp <IP do switch> para saber em qual porta o MAC da sonda reapareceu" if not loc_snmp
                         else "Desative/desconecte a porta indicada e repita o teste",
                         "Nessa porta, procure: rádio/STM-1/E1 em loop remoto, conversor de mídia em teste, fibra em \"U\"",
                         "Ative proteção de loopback/loop-protect nas portas de acesso dos switches"]))
                elif cls == "l2":
                    onde = loc_snmp2 + loc_passiva or sem_local
                    ev = [f"Cada broadcast de teste voltou até {r['copias_max']} vezes "
                          f"({r['copias_total']} cópias no total, {r['tardias']} depois de 50 ms) — {vl}"]
                    out.append(Achado(
                        "L2_LOOP_ATIVO", "2", "crítico",
                        f"Loop de camada 2 ATIVO — tempestade de broadcast ({vl})",
                        onde, ev + self._evidencias_passivas(fontes), _ACAO_L2))
                if r["voltaram"] == 0 and r["espelho_voltou"] == 0 and r["sondas"]:
                    pass
            if sonda.estrangeiras:
                out.append(Achado("OUTRO_VORTICE", "-", "info", "Outro Vórtice está testando esta rede agora",
                                  [], [f"{sonda.estrangeiras} sonda(s) de outra execução recebidas"], []))

        tem_l2 = any(a.codigo == "L2_LOOP_ATIVO" for a in out)

        # --- quadros circulando (passivo) -----------------------------
        if self.repetidos and not tem_l2:
            ev = self._evidencias_passivas(fontes)
            if sonda is not None and any(sonda.resumo_vlan(v)["voltaram"] == 0 for v in sonda.vlans):
                ev.append("As sondas não voltaram: o loop está saturado e descarta quadros novos "
                          "(ou o loop está em outra VLAN que passa por esta porta)")
            out.append(Achado(
                "L2_LOOP_PASSIVO", "2", "crítico",
                "Loop de camada 2 ATIVO — quadros idênticos circulando",
                loc_snmp2 + loc_passiva or sem_local, ev, _ACAO_L2))
            tem_l2 = True

        pares = defaultdict(lambda: {"sonda": [], "passivo": 0})
        if sonda is not None:
            for (va, vb), n in sonda.vlans_cruzadas.items():
                pares[tuple(sorted((va, vb)))]["sonda"].append((va, vb, n))
        for par, n in self.pontes_vlan.items():
            if n >= 3:
                pares[par]["passivo"] = n
        def nome(v):
            return f"VLAN {v}" if v else "sem tag"

        for (va, vb), info in sorted(pares.items()):
            ev = [f"Sonda enviada na {nome(x)} voltou marcada como {nome(y)} ({n} cópia(s))" for x, y, n in info["sonda"]]
            if info["passivo"]:
                ev.append(f"{info['passivo']} quadros idênticos apareceram nas duas VLANs em menos de 1 s")
                origens = self.pontes_origens.get((va, vb), Counter())
                if origens:
                    ev.append("Equipamentos cujo tráfego atravessou de uma VLAN para a outra:")
                    ev += [f"  {self.rotulo_mac(m)}" for m, _ in origens.most_common(5)]
            forte = info["sonda"] or info["passivo"] >= 10
            out.append(Achado(
                "L2_PONTE_VLAN", "2", "crítico" if forte else "alto",
                f"Ponte entre {nome(va)} e {nome(vb)}",
                loc_snmp or [f"Um cabo ou equipamento está ligando uma porta da {nome(va)} a uma porta da {nome(vb)}"],
                ev,
                ["Procure cabo ligando portas de acesso de VLANs diferentes, ou equipamento em modo bridge com duas interfaces",
                 "Confira VLAN nativa diferente nos dois lados de um tronco (native VLAN mismatch)",
                 "Quem atravessou ajuda a achar o lado de origem: siga a porta desses equipamentos no switch"]))

        if self.eco_proprio and sonda is None and not tem_l2:
            out.append(Achado(
                "ECO_PROPRIO", "1/2", "alto", "Quadros do próprio notebook estão voltando",
                [f"Interface {self.iface} ou o domínio de broadcast dela"],
                [f"{self.eco_proprio} quadros com o MAC deste notebook chegaram de fora"],
                ["Rode sem --passivo para o Vórtice distinguir loopback no cabo, loopback remoto ou loop de camada 2"]))

        # --- STP ------------------------------------------------------
        out += self._achados_stp(dur, tem_l2)

        # --- LLDP/CDP: mesmo equipamento por duas portas --------------
        por_chassi = defaultdict(list)
        for (proto, chassi, porta), i in self.vizinhos.items():
            if i["n"] >= 2 or tem_l2:
                por_chassi[(proto, chassi)].append((porta, i))
        for (proto, chassi), lst in por_chassi.items():
            if len(lst) < 2:
                continue
            v = lst[0][1]["viz"]
            portas = ", ".join(sorted(p for p, _ in lst))
            out.append(Achado(
                "L2_VIZINHO_DUAS_PORTAS", "2", "crítico" if tem_l2 else "alto",
                (f"Duas portas do mesmo equipamento chegam a este segmento ({proto})" if tem_l2 else
                 f"Loop físico sem tempestade (contido): duas portas do mesmo equipamento chegam a este segmento ({proto})"),
                [f"{v.rotulo}{' — ' + v.ip_gerencia if v.ip_gerencia else ''}: portas {portas}"],
                [f"Anúncios {proto} do mesmo equipamento ({chassi}) por {len(lst)} portas diferentes",
                 "Essas portas estão interligadas por fora: hub/switch não gerenciado, cabo ou bridge entre elas"],
                ["Siga os cabos dessas portas: um deles vai para um switch não gerenciado ou volta para o mesmo equipamento",
                 "Se a redundância for intencional, garanta STP/RSTP ativo nas duas portas"]))

        # --- broadcast alto sem repetição -----------------------------
        med_b, pico_b = self.taxa("bcast")
        if pico_b >= self.limiar_bcast and not tem_l2:
            top = [f"{self.rotulo_mac(m)}: {n} quadros" for m, n in self.bcast_por_origem.most_common(5)]
            out.append(Achado(
                "BROADCAST_ALTO", "2", "médio", "Taxa de broadcast elevada (sem quadros repetidos)",
                ["Origens que mais enviaram broadcast:"] + top,
                [f"Pico de {pico_b} broadcasts/s (média {med_b:.0f}/s); limiar {self.limiar_bcast}/s",
                 "Sem repetição de quadros idênticos: parece um equipamento falante, não um loop"],
                ["Verifique os equipamentos listados; um loop costuma mostrar quadros repetidos"]))

        # --- camada 1: link oscilando ---------------------------------
        if self.trocas_link_ini is not None and self.trocas_link_fim is not None:
            d = self.trocas_link_fim - self.trocas_link_ini
            if d > 0:
                out.append(Achado(
                    "L1_LINK_OSCILANDO", "1", "médio", "O link da interface oscilou durante a captura",
                    [f"Interface {self.iface} e o cabo/porta ligados a ela"],
                    [f"{d} mudança(s) de estado do link (carrier_changes)"],
                    ["Verifique conector, cabo, SFP e negociação de velocidade/duplex",
                     "Se a porta do switch tiver proteção de loop, ela pode estar desligando e religando"]))

        # --- captura sobrecarregada ----------------------------------
        if self.segundos and "descartes" in self.segundos[-1]:
            rec, desc = self.segundos[-1]["kernel"], self.segundos[-1]["descartes"]
            if desc and rec:
                out.append(Achado("CAPTURA_SATURADA", "-", "info",
                                  "A captura não acompanhou todo o tráfego",
                                  [], [f"O kernel descartou {desc} de {rec} quadros ({100 * desc / rec:.1f}%) — "
                                       "sinal de tráfego muito intenso; as contagens são mínimos"], []))

        if not any(GRAVIDADES[a.gravidade] <= 2 for a in out):
            cobertura = []
            if sonda is not None:
                vls = ", ".join(str(v) if v else "sem tag" for v in sonda.vlans)
                cobertura.append(f"Sondas ativas testadas em: {vls}")
            else:
                cobertura.append("Modo passivo: nenhum quadro foi transmitido")
            cobertura.append(f"{self.total['total']} quadros analisados em {dur} s")
            out.append(Achado("SEM_LOOP", "-", "info", "Nenhum loop detectado", [], cobertura,
                              ["Loops só aparecem na VLAN em que acontecem: em porta tronco, use --vlan para testar outras VLANs",
                               "Um loop físico contido pelo STP não gera tempestade; quando visível, aparece aqui como \"duas portas do mesmo switch\""]))

        loops = [a for a in out if a.codigo.startswith(("L1_LOOPBACK", "L2_LOOP", "L2_PONTE", "ECO_PROPRIO"))]
        out += self._achados_multicast(dur, loops)
        out.sort(key=lambda a: GRAVIDADES[a.gravidade])
        return out

    def _achados_stp(self, dur: int, tem_l2: bool) -> list[Achado]:
        out = []
        por_bridge = defaultdict(list)
        for (bridge, porta, vlan), i in self.stp.items():
            if i["n"] >= 2 or tem_l2:
                por_bridge[(i["bpdu"].bridge_mac, vlan)].append((porta, i))
        for (bmac, vlan), lst in por_bridge.items():
            if len(lst) < 2:
                continue
            portas = ", ".join(sorted(p for p, _ in lst))
            fwd = [p for p, i in lst if i["encaminhando"] and "designated" in i["papeis"]]
            vl = f" na VLAN {vlan}" if vlan else ""
            ativo = len(fwd) >= 2
            out.append(Achado(
                "STP_DUAS_PORTAS", "2", "crítico" if (ativo or tem_l2) else "alto",
                f"Duas portas do mesmo switch no mesmo segmento{vl}"
                + (" — ambas ENCAMINHANDO" if ativo else ""),
                [f"Switch {self.nome_bridge(bmac)}: portas STP {portas} (prioridade.número)"],
                [f"BPDUs do mesmo switch chegaram por {len(lst)} portas diferentes",
                 ("As duas se anunciam como designated/forwarding: o STP não está bloqueando"
                  if ativo else "O STP deveria colocar uma delas em backup e parar de enviar BPDU por ela"),
                 "Há um caminho externo (hub, switch não gerenciado ou cabo) ligando essas portas"],
                ["No switch, veja o estado STP dessas portas (ex.: show spanning-tree) e siga os cabos delas",
                 "Se uma delas tiver bpdufilter/STP desativado, isso explica o loop"]))

        tcs = [(i["tc"], k, i) for k, i in self.stp.items() if i["tc"]]
        tcn = sum(self.tcn_de.values())
        if tcs or tcn:
            pct = 100 * len(self._segundos_com_tc) / dur
            onde = []
            for n, (bridge, porta, vlan), i in sorted(tcs, key=lambda x: -x[0])[:4]:
                vl = f" VLAN {vlan}" if vlan else ""
                onde.append(f"Switch {self.nome_bridge(i['bpdu'].bridge_mac)} porta {porta}{vl}: {n} BPDU(s) com TC")
            for mac, n in self.tcn_de.most_common(3):
                onde.append(f"{self.rotulo_mac(mac)}: {n} BPDU(s) TCN")
            out.append(Achado(
                "STP_TOPOLOGIA_INSTAVEL" if pct >= 30 else "STP_MUDANCA_TOPOLOGIA", "2",
                "alto" if pct >= 30 else "médio",
                "Topologia STP instável" if pct >= 30 else "Mudança de topologia STP durante a captura",
                onde,
                [f"Sinal de TC em {len(self._segundos_com_tc)} de {dur} s ({pct:.0f}% da captura)",
                 "Cada TC faz os switches esvaziarem a tabela de MAC e inundarem tráfego (multicast/TS incluso)"],
                ["No switch indicado, consulte os contadores de mudança de topologia e a porta de origem "
                 "(ex.: show spanning-tree detail); costuma ser uma porta oscilando ou um loop intermitente",
                 "Portas de equipamentos finais devem ser edge/portfast para não gerar TC"]))

        for vlan, raizes in self.raizes.items():
            if len(raizes) >= 2:
                vl = f"VLAN {vlan}" if vlan else "segmento"
                out.append(Achado(
                    "STP_VARIAS_RAIZES", "2", "médio", f"Mais de uma raiz STP anunciada no {vl}",
                    sorted(raizes),
                    ["Switches discordam de quem é a raiz — domínios STP misturados ou BPDUs sendo filtrados"],
                    ["Confira prioridades (a raiz deve ser o switch principal) e portas com bpdufilter"]))
        return out

    # ------------------------------------------------------------ auxiliares

    def _fontes_circulando(self) -> list[str]:
        lst = sorted(self.circulando.items(), key=lambda x: -x[1]["copias"])[:6]
        out = []
        for mac, c in lst:
            vl = ", ".join(str(v) if v else "sem tag" for v in sorted(c["vlans"]))
            tipos = "; ".join(sorted(t for t in c["tipos"] if t))[:120]
            out.append(f"{self.rotulo_mac(mac)} — {c['copias']} cópias extras (VLAN {vl}) — {tipos}")
        return out

    def _evidencias_passivas(self, fontes: list[str]) -> list[str]:
        ev = []
        med, pico = self.taxa_kernel()
        mb, pb = self.taxa("bcast")
        ev.append(f"Tráfego recebido: média {med:.0f} quadros/s, pico {pico:.0f}/s; broadcast pico {pb:.0f}/s")
        if self.repetidos:
            ev.append(f"{self.repetidos} cópias extras de quadros idênticos (mesmo quadro >= {LIMIAR_REPETICOES}x em 1 s)")
        if self.eco_proprio:
            ev.append(f"{self.eco_proprio} quadros do próprio notebook voltaram")
        if fontes:
            ev.append("Tráfego que está circulando no loop (quem originou, não onde está o loop):")
            ev += ["  " + f for f in fontes]
        return ev

    def _locais_passivos(self) -> list[str]:
        """Pistas de localização que vêm só do tráfego (STP e LLDP/CDP)."""
        locais = []
        por_bridge = defaultdict(set)
        for (bridge, porta, vlan), i in self.stp.items():
            por_bridge[i["bpdu"].bridge_mac].add(porta)
        for bmac, portas in por_bridge.items():
            if len(portas) >= 2:
                locais.append(f"Switch {self.nome_bridge(bmac)}: portas STP {', '.join(sorted(portas))} "
                              "aparecem juntas neste segmento")
        por_chassi = defaultdict(set)
        nomes = {}
        for (proto, chassi, porta), i in self.vizinhos.items():
            por_chassi[chassi].add(porta)
            nomes[chassi] = i["viz"].rotulo
        for chassi, portas in por_chassi.items():
            if len(portas) >= 2:
                locais.append(f"{nomes[chassi]}: portas {', '.join(sorted(portas))} chegam ao mesmo segmento (LLDP/CDP)")
        return locais

    # ------------------------------------------------------------ multicast / IGMP

    def _achados_multicast(self, dur: int, loops: Optional[list] = None) -> list:
        mc = self.mc
        out = []
        tc = set(self._segundos_com_tc)
        tempestade = {int(s.get("t", 0)) - 1 for s in self.segundos if s.get("dup")}
        gatilhos = tc | tempestade

        def explicado(t: float) -> bool:
            if loops:  # com loop ativo na captura, ele explica as falhas do multicast
                return True
            return any(0 <= t - g <= JANELA_CORRELACAO_S for g in gatilhos)

        afetados, soltos = [], []
        for f in mc.fluxos_ordenados():
            ev_i = [(t, d) for t, d in f.interrupcoes]
            ev_c = list(f.erros_cc)
            exp_i = [x for x in ev_i if explicado(x[0])]
            exp_c = [t for t in ev_c if explicado(t)]
            # só os 500 primeiros erros têm horário: o total é dividido na mesma proporção
            cc_exp = round(f.total_cc * len(exp_c) / len(ev_c)) if ev_c else 0
            exp_r = sum(n for t, n in f.perdas_rtp_ev if explicado(t))
            if exp_i or cc_exp or exp_r:
                afetados.append((f, exp_i, cc_exp, exp_r))
            soltos_r = f.perdas_rtp - exp_r
            if len(ev_i) > len(exp_i) or f.total_cc > cc_exp or soltos_r:
                soltos.append((f, [x for x in ev_i if x not in exp_i], f.total_cc - cc_exp, soltos_r))

        if afetados:
            onde = []
            for f, ei, ec, er in afetados:
                partes = []
                if ei:
                    partes.append(f"{len(ei)} interrupção(ões), a maior de {max(d for _t, d in ei) * 1000:.0f} ms")
                if ec:
                    partes.append(f"{ec} erro(s) de continuidade")
                if er:
                    partes.append(f"{er} pacote(s) RTP perdido(s)")
                onde.append(f"{_fluxo_txt(f)}: " + ", ".join(partes))
            origem = []
            for (bridge, porta, vlan), i in sorted(self.stp.items(), key=lambda x: -x[1]["tc"])[:3]:
                if i["tc"]:
                    origem.append(f"TC anunciado pelo switch {self.nome_bridge(i['bpdu'].bridge_mac)} porta {porta}")
            causa = "mudança de topologia STP" if tc else "tempestade/loop"
            if tc and tempestade:
                causa = "mudança de topologia STP e tempestade/loop"
            if loops:
                causa = "o loop (" + loops[0].titulo.split(" — ")[0].split(" (")[0].lower() + ")"
            total_i = sum(len(x[1]) for x in afetados)
            if loops:
                ev_impacto = [f"As falhas aconteceram durante {causa}: cópias e quadros fora de ordem chegam aos "
                              "receptores e o TS fica com erros de continuidade"]
                acao_impacto = ["Resolva o loop indicado acima: as falhas no multicast são consequência dele",
                                "Em SFN, cada interrupção pode tirar a rede de sincronismo: trate como prioridade"]
            else:
                ev_impacto = [f"Os eventos aconteceram até {JANELA_CORRELACAO_S} s depois de uma {causa}",
                              "Na mudança de topologia os switches esvaziam a tabela de MAC e o IGMP snooping: o "
                              "multicast é inundado ou some até ser reaprendido, e os transmissores recebem o TS com falhas",
                              f"Sinal de TC em {len(tc)} s da captura" if tc else "Quadros circulando durante a captura"]
                acao_impacto = None
            out.append(Achado(
                "MCAST_IMPACTO_REDE", "mcast", "crítico" if total_i else "alto",
                f"{'O loop' if loops else 'A ' + causa} afetou o multicast (TS)",
                onde + origem,
                ev_impacto,
acao_impacto or ["Ache e estabilize a porta que gera a mudança de topologia (porta oscilando ou loop intermitente)",
                 "Portas de transmissores, encoders e gateways devem ser edge/portfast para não gerar TC",
                 "Confira se o IGMP snooping reaprende rápido depois de um TC (querier presente, consulta após TC)",
                 "Em SFN, cada interrupção pode tirar a rede de sincronismo: trate como prioridade"]))

        for f, ei, nc, nr in soltos:
            partes, ev = [], []
            if ei:
                partes.append(f"{len(ei)} interrupção(ões)")
                ev += [f"Parou em t={t:.1f} s por {d * 1000:.0f} ms" for t, d in ei[:5]]
            if nc > 0:
                partes.append(f"{nc} erro(s) de continuidade")
            if nr:
                partes.append(f"{nr} pacote(s) RTP perdido(s)")
            out.append(Achado(
                "MCAST_FLUXO_COM_FALHAS", "mcast", "alto",
                f"Fluxo multicast com falhas: {', '.join(partes)}",
                [_fluxo_txt(f), f"Origem: {self.equipamento(f.origem, f.mac)}"],
                ev + ["Sem mudança de topologia ou loop nos 10 s anteriores: procure perda no enlace, na origem "
                      "ou congestionamento"],
                ["Confira contadores de erro/descarte das portas do caminho (origem → switch → esta porta)",
                 "Verifique se a taxa do fluxo cabe nos enlaces do caminho (rádio, STM-1)"]))

        # --- IGMP -----------------------------------------------------
        vlans = {q.vlan for q in mc.queriers.values()} | {f.vlan for f in mc.fluxos.values()} | \
            {v for v, _g in mc.membros}
        for vlan in sorted(vlans):
            vl = f"VLAN {vlan}" if vlan else "segmento"
            qs = [q for q in mc.queriers.values() if q.vlan == vlan]
            tem_trafego = any(f.vlan == vlan for f in mc.fluxos.values()) or any(v == vlan for v, _g in mc.membros)
            if not qs and tem_trafego and dur >= INTERVALO_PADRAO_QUERY_S + 5:
                out.append(Achado(
                    "IGMP_SEM_QUERIER", "mcast", "alto", f"Nenhum querier IGMP no {vl}",
                    [f"Nenhuma consulta IGMP em {dur} s (o intervalo padrão é {INTERVALO_PADRAO_QUERY_S} s)"],
                    ["Sem querier, os switches com IGMP snooping deixam os grupos expirarem: o multicast para "
                     "ou passa a ser inundado em todas as portas"],
                    ["Ative o querier de IGMP snooping em um switch da VLAN (de preferência o mais central, "
                     "com IP válido na VLAN)"]))
            if len({q.ip for q in qs}) >= 2:
                eleito = mc.querier_eleito(vlan)
                out.append(Achado(
                    "IGMP_VARIOS_QUERIERS", "mcast", "médio", f"Mais de um querier IGMP no {vl}",
                    [f"{q.ip} ({self.rotulo_mac(q.mac)}) - IGMPv{'/'.join(map(str, sorted(q.versoes)))}, "
                     f"{len(q.tempos)} consulta(s)" for q in qs],
                    [f"Pela eleição, quem deveria ficar é {eleito.ip} (menor IP); os outros deveriam parar de consultar",
                     "Queriers que não se enxergam (VLAN partida, consultas filtradas) continuam consultando "
                     "e confundem o snooping"],
                    ["Deixe um único querier por VLAN e desative o querier nos demais switches"]))
            versoes_q = set().union(*[q.versoes for q in qs]) if qs else set()
            if len(versoes_q) >= 2:
                out.append(Achado(
                    "IGMP_VERSOES_MISTURADAS", "mcast", "médio", f"Queriers com versões diferentes de IGMP no {vl}",
                    [f"Versões vistas nas consultas: {', '.join('v' + str(v) for v in sorted(versoes_q))}"],
                    ["Com versões diferentes, hosts e switches caem para a menor versão e o snooping pode "
                     "ignorar reports"],
                    ["Padronize a versão do IGMP (v2 ou v3) em todos os switches da VLAN"]))
            ssm = [g for v, g in mc.ssm if v == vlan]
            if ssm and versoes_q and max(versoes_q) < 3:
                out.append(Achado(
                    "IGMP_SSM_SEM_V3", "mcast", "alto", f"Pedidos de multicast com fonte (SSM) e querier sem IGMPv3 no {vl}",
                    [f"Grupos pedidos com fonte: {', '.join(sorted(ssm))}"],
                    [f"O querier fala IGMPv{max(versoes_q)}; pedidos com fonte só funcionam com IGMPv3"],
                    ["Configure o IGMP snooping/querier em v3, ou peça os grupos sem fonte (ASM)"]))
            zero = [q for q in qs if q.ip == "0.0.0.0"]
            if zero:
                out.append(Achado(
                    "IGMP_QUERIER_ZERO", "mcast", "médio", f"Querier IGMP com endereço 0.0.0.0 no {vl}",
                    [f"{self.rotulo_mac(q.mac)}" for q in zero],
                    ["Alguns equipamentos ignoram consultas vindas de 0.0.0.0 e não respondem, "
                     "e o grupo expira no snooping"],
                    ["Dê ao querier um IP válido na VLAN (configuração do querier de IGMP snooping no switch)"]))

        inund = mc.inundados()
        if inund:
            mb = sum(f.mbps() for f in inund)
            apos_tc = [f for f in inund if explicado(round(f.t0 - self.inicio, 2)) and f.t0 - self.inicio > 2]
            out.append(Achado(
                "MCAST_INUNDADO", "mcast", "alto" if apos_tc else "médio",
                f"Multicast chegando sem ter sido pedido: {len(inund)} fluxo(s), {mb:.1f} Mb/s",
                [_fluxo_txt(f) + (" - apareceu logo após TC/loop" if f in apos_tc else "") for f in inund[:8]],
                ["O notebook não pediu esses grupos: o switch está inundando o multicast nesta porta",
                 "Causas comuns: IGMP snooping desligado, sem querier, tabela esvaziada por mudança de topologia, "
                 "ou porta configurada como porta de roteador multicast"]
                + (["Pode ser normal se esta for uma porta de monitoramento (espelho) ou se o switch não usa snooping"]),
                ["Confira se o IGMP snooping está ativo nesta VLAN e se há querier",
                 "Em rede de TS, inundação faz o multicast chegar onde não deve e sobrecarrega enlaces (rádio, STM-1)"]))
        return out

    def secao_multicast(self) -> list:
        mc = self.mc
        L = []
        vlans = sorted({q.vlan for q in mc.queriers.values()} | {f.vlan for f in mc.fluxos.values()}
                       | {v for v, _g in mc.membros})
        for vlan in vlans:
            vl = f" (VLAN {vlan})" if vlan else ""
            qs = sorted((q for q in mc.queriers.values() if q.vlan == vlan), key=lambda q: socket.inet_aton(q.ip))
            for q in qs:
                iv = q.intervalo()
                L.append(f"Querier{vl}: {self.equipamento(q.ip, q.mac)} - IGMPv{'/'.join(map(str, sorted(q.versoes)))}"
                         + (f", consulta a cada ~{iv:.0f} s" if iv else f", {len(q.tempos)} consulta(s) vista(s)"))
            if not qs:
                dur = len(self.segundos)
                if dur < INTERVALO_PADRAO_QUERY_S + 5:
                    L.append(f"Querier{vl}: nenhuma consulta vista em {dur} s "
                             f"(o intervalo padrão é {INTERVALO_PADRAO_QUERY_S} s; use -t 130 para confirmar)")
                else:
                    L.append(f"Querier{vl}: nenhum")
            for (v, g), membros in sorted(mc.membros.items()):
                if v != vlan:
                    continue
                quem = ", ".join(sorted(membros))
                L.append(f"Grupo pedido{vl}: {g} ← {quem}" + (" (SSM)" if (v, g) in mc.ssm else ""))
        if mc.fluxos:
            L.append("Fluxos recebidos nesta porta:")
            for f in mc.fluxos_ordenados():
                marca = "" if f.grupo in mc.grupos_do_host else "  [não pedido]"
                L.append(f"  {_fluxo_txt(f)}  CC: {f.total_cc}  interrupções: {len(f.interrupcoes)}"
                         + (f"  perdas RTP: {f.perdas_rtp}" if f.tipo == "RTP/TS" else "") + marca)
            if mc.fluxos_ignorados:
                L.append(f"  (+ pacotes de outros fluxos não analisados; limite de {len(mc.fluxos)} fluxos)")
        return L


_ACAO_L2 = [
    "Desconecte as portas/cabos indicados em \"Onde\" um a um e repita o teste até as cópias sumirem",
    "Procure switch não gerenciado, hub ou cabo ligando duas tomadas/portas da mesma rede",
    "Confirme STP/RSTP ativo e sem bpdufilter nas portas entre switches; ative storm-control e loop-protect",
    "Em rede de TS multicast (BTS/SFN), um loop derruba o IGMP snooping e inunda o multicast — priorize isolar",
]


def _descrever(eth: Q.Ethernet) -> str:
    if eth.tipo == Q.ETH_ARP:
        return "ARP"
    if eth.tipo == 0x0800:
        return "IPv4"
    if eth.tipo == 0x86DD:
        return "IPv6"
    if eth.tipo == Q.ETH_LLDP:
        return "LLDP"
    if eth.llc and eth.llc[0] == 0x42:
        return "BPDU STP"
    if eth.snap:
        return f"SNAP {eth.snap[0]:06x}/{eth.snap[1]:04x}"
    return f"ethertype 0x{eth.tipo:04x}"


def _fluxo_txt(f) -> str:
    vl = f" VLAN {f.vlan}" if f.vlan else ""
    return f"{f.grupo} ← {f.origem}:{f.porta}{vl} ({f.tipo}, {f.mbps():.1f} Mb/s)"
