"""Linha de comando do Vórtice."""

from __future__ import annotations

import argparse
import os
import sys
import time
from pathlib import Path

from . import __version__
from . import quadros as Q
from . import rede
from .detector import GRAVIDADES, Detector
from .localizar import Localizador
from .sonda import Sondador
from .tela import Tela, numero, salvar_json, sem_cor

EXEMPLOS = """
exemplos:
  sudo vortice                          # escolhe a interface de cabo, 20 s, sondas na VLAN da porta
  sudo vortice -i enx00e04c0a3e90 -t 30
  sudo vortice --passivo                # só escuta, não transmite nada
  sudo vortice --vlan 1,400             # porta tronco: testa as VLANs 1 e 400 com tag
  sudo vortice --snmp 10.0.0.2,10.0.0.3 --comunidade public    # aponta a porta do loop nos switches
  sudo vortice --snmp auto              # consulta os switches que se anunciarem por LLDP/CDP
  sudo vortice -t 0 --log               # vigia até Ctrl+C, mostrando eventos

códigos de saída: 0 = sem loop · 2 = loop/problema encontrado · 1 = erro
"""


class _Formatador(argparse.RawDescriptionHelpFormatter):
    def add_usage(self, usage, actions, groups, prefix=None):
        return super().add_usage(usage, actions, groups, prefix or "uso: ")


def argumentos(argv=None):
    p = argparse.ArgumentParser(
        prog="vortice",
        description="Vórtice — localiza loops de camada 1 (loopback físico) e camada 2 (tempestade de broadcast, "
                    "ponte entre VLANs, STP) e indica onde eles estão.",
        epilog=EXEMPLOS, formatter_class=_Formatador, add_help=False)
    p._optionals.title = "opções"
    p.add_argument("-h", "--help", action="help", help="mostra esta ajuda e sai")
    p.add_argument("-i", "--interface", metavar="NOME", help="interface de rede (padrão: a de cabo com link)")
    p.add_argument("-t", "--tempo", type=float, metavar="SEG", default=20, help="duração em segundos (0 = até Ctrl+C; padrão 20)")
    p.add_argument("--passivo", action="store_true", help="não envia sondas, só escuta")
    p.add_argument("--sondas", type=int, metavar="N", default=5, help="rodadas de sondas (padrão 5, 1 por segundo)")
    p.add_argument("--vlan", metavar="LISTA", default="", help="VLANs para sondar com tag 802.1Q, ex.: 1,400 (padrão: sem tag)")
    p.add_argument("--snmp", metavar="IPs", default="", help="IPs dos switches para localizar a porta do loop, ou 'auto'")
    p.add_argument("--comunidade", metavar="TEXTO", default="public", help="comunidade SNMP v2c (padrão public)")
    p.add_argument("--limiar-broadcast", type=int, metavar="N", default=300, help="broadcasts/s considerados altos (padrão 300)")
    p.add_argument("--json", metavar="ARQ", help="salva o resultado completo em JSON")
    p.add_argument("--relatorio", metavar="ARQ", help="salva o relatório em texto")
    p.add_argument("--log", action="store_true", help="mostra os eventos enquanto acontecem")
    p.add_argument("--sem-cor", action="store_true", help="relatório sem cores")
    p.add_argument("--atalho", action="store_true",
                   help="modo do ícone/duplo clique: salva o relatório em ~/Vortice e espera Enter para fechar")
    p.add_argument("--listar-interfaces", action="store_true", help="lista as interfaces e sai")
    p.add_argument("--versao", action="version", version=f"Vórtice {__version__}", help="mostra a versão e sai")
    return p.parse_args(argv)


def _vlans(txt: str) -> list[int]:
    if not txt:
        return [0]
    out = []
    for parte in txt.replace(" ", "").split(","):
        if not parte:
            continue
        if "-" in parte:
            a, b = parte.split("-", 1)
            out += list(range(int(a), int(b) + 1))
        else:
            out.append(int(parte))
    for v in out:
        if not 0 <= v <= 4094:
            raise SystemExit(f"VLAN inválida: {v}")
    return out or [0]


def _preparar_console() -> None:
    if sys.platform == "win32":
        os.system("")  # liga as cores ANSI no console do Windows 10+
        for f in (sys.stdout, sys.stderr):
            try:
                f.reconfigure(encoding="utf-8", errors="replace")
            except (AttributeError, ValueError):
                pass


def _pasta_relatorios() -> Path:
    casa = Path.home()
    usuario = os.environ.get("SUDO_USER")
    if usuario and sys.platform != "win32":
        import pwd
        try:
            casa = Path(pwd.getpwnam(usuario).pw_dir)
        except KeyError:
            pass
    if sys.platform == "win32":
        docs = casa / "Documents"
        casa = docs if docs.exists() else casa
    pasta = casa / "Vortice"
    pasta.mkdir(parents=True, exist_ok=True)
    _dono(str(pasta))
    return pasta


def main(argv=None) -> int:
    _preparar_console()
    if argv is None and getattr(sys, "frozen", False) and len(sys.argv) == 1:
        argv = ["--atalho"]  # .exe aberto com duplo clique
    a = argumentos(argv)
    if a.atalho:
        if not a.snmp:
            a.snmp = "auto"
        pasta = _pasta_relatorios()
        carimbo = time.strftime("%Y-%m-%d_%H%M%S")
        a.relatorio = a.relatorio or str(pasta / f"vortice_{carimbo}.txt")
        a.json = a.json or str(pasta / f"vortice_{carimbo}.json")
        a.log = True
    try:
        return _executar(a)
    finally:
        if a.atalho:
            try:
                input("\nPressione Enter para fechar…")
            except (EOFError, KeyboardInterrupt):
                pass


def _executar(a) -> int:
    tela = Tela(cor=False if a.sem_cor else None, log=a.log)

    try:
        if a.listar_interfaces:
            for i in rede.listar():
                print(i.descricao)
            return 0
        if not rede.eh_root():
            tela.aviso("o Vórtice precisa capturar e enviar quadros crus: rode com sudo (ex.: sudo vortice)")
            return 1
        return _capturar(a, tela)
    except OSError as e:
        tela.aviso(str(e))
        return 1


def _capturar(a, tela) -> int:
    if a.interface:
        if not rede.existe(a.interface):
            tela.aviso(f"interface {a.interface} não existe. Use --listar-interfaces.")
            return 1
        iface = rede.interface(a.interface)
    else:
        iface = rede.escolher()
        if iface is None:
            tela.aviso("nenhuma interface de cabo encontrada. Use -i <interface>.")
            return 1
    try:
        rede.aguardar_cabo(iface.nome, tela.aviso)
    except KeyboardInterrupt:
        return 1
    iface = rede.interface(iface.nome)
    vlans = _vlans(a.vlan)

    cap = rede.Captura(iface.nome, iface.mac)
    det = Detector(iface.rotulo, iface.mac, a.limiar_broadcast)
    det.trocas_link_ini = rede.trocas_de_link(iface.nome)
    det.mc.grupos_do_host = rede.grupos_do_host(iface.nome)
    sond = None if a.passivo else Sondador(cap, iface.mac, vlans)
    if sond:
        det.mac_sonda = sond.mac_sonda

    loc = None
    snmp_auto = a.snmp.strip().lower() == "auto"
    if a.snmp and not a.passivo:
        loc = Localizador(a.comunidade, sond.mac_sonda, Q.mac_bytes(iface.mac), vlans)
        if not snmp_auto:
            for ip in [x.strip() for x in a.snmp.split(",") if x.strip()]:
                loc.adicionar(ip)
                tela.evento(f"SNMP: consultando {ip}")
    elif a.snmp and a.passivo:
        tela.aviso("--snmp precisa das sondas; ignorado no modo --passivo")

    modo = "passivo (nada transmitido)" if a.passivo else \
        "sondas ativas, " + ", ".join(f"VLAN {v}" if v else "sem tag" for v in vlans)
    tela.evento(f"Vórtice {__version__} em {iface.rotulo} ({iface.mac}) — {modo}")
    if loc and loc.alvos:
        # dá tempo de ler nomes de portas e contadores antes da 1ª sonda
        for alvo in loc.alvos.values():
            alvo.pronto.wait(6)

    inicio = time.monotonic()
    prox_tick = inicio + 1
    prox_sonda = inicio + 2.0
    rodadas = 0
    duracao = a.tempo if a.tempo > 0 else float("inf")
    vistos_viz, vistos_bridge = set(), set()
    avisou_loop = False
    retornos_ant = 0

    try:
        while True:
            agora = time.monotonic()
            if agora - inicio >= duracao:
                break
            espera = max(0.0, min(prox_tick, prox_sonda) - agora)
            if cap.esperar(espera):
                for q in cap.ler(2048):
                    eth = det.processar(q.t, q.dados, q.tipo_pacote, q.vlan)
                    if eth is not None and eth.tipo == Q.ETH_SONDA and sond and not q.saida:
                        s = Q.sonda(eth)
                        if s:
                            sond.registrar(s, q.t, q.vlan if q.vlan is not None else eth.vlan)
            agora = time.monotonic()

            if sond and agora >= prox_sonda:
                continuar = rodadas < a.sondas or (loc is not None and agora - inicio < duracao - 1.5)
                if continuar:
                    sond.rodada()
                    rodadas += 1
                    prox_sonda = agora + (1.0 if rodadas < a.sondas else 2.0)
                else:
                    prox_sonda = float("inf")

            if agora >= prox_tick:
                prox_tick += 1
                s = det.tick(agora, cap.estatisticas())
                # eventos
                for k, i in det.vizinhos.items():
                    if k not in vistos_viz:
                        vistos_viz.add(k)
                        v = i["viz"]
                        tela.evento(f"{v.protocolo}: {v.rotulo} porta {v.porta}"
                                    + (f" (gerência {v.ip_gerencia})" if v.ip_gerencia else ""))
                        if loc is not None and v.ip_gerencia and (snmp_auto or v.ip_gerencia in loc.alvos):
                            if snmp_auto and loc.adicionar(v.ip_gerencia, v.porta):
                                tela.evento(f"SNMP: consultando {v.ip_gerencia} (anunciado por {v.rotulo})")
                            elif v.ip_gerencia in loc.alvos and not loc.alvos[v.ip_gerencia].porta_dica:
                                loc.alvos[v.ip_gerencia].porta_dica = v.porta
                for (bridge, porta, vlan), i in det.stp.items():
                    if (bridge, porta, vlan) not in vistos_bridge:
                        vistos_bridge.add((bridge, porta, vlan))
                        b = i["bpdu"]
                        tela.evento(f"BPDU {b.protocolo}: switch {bridge} porta {porta} papel {b.papel}"
                                    + (f" VLAN {vlan}" if vlan else "") + f" raiz {b.raiz}")
                if loc is not None and det.circulando:
                    for mac, _c in sorted(det.circulando.items(), key=lambda x: -x[1]["copias"])[:4]:
                        if mac != det.mac_real and mac != det.mac_sonda:
                            loc.observar(mac)
                if det.repetidos and not avisou_loop:
                    avisou_loop = True
                    tela.evento("ALERTA: quadros idênticos circulando — loop de camada 2 em andamento")
                ret = sum(r.copias for d in (sond.res.broadcast.values() if sond else []) for r in d.values())
                if sond and ret != retornos_ant:
                    if retornos_ant == 0:
                        tela.evento(f"ALERTA: sonda voltou ({ret} cópia(s)) — há loop no domínio")
                    retornos_ant = ret
                # status
                dec = int(agora - inicio)
                tot = f"{dec}/{int(duracao)} s" if duracao != float("inf") else f"{dec} s"
                kq = s.get("kernel")
                qps = (kq - det.segundos[-2].get("kernel", 0)) if (kq is not None and len(det.segundos) > 1) else s.get("total", 0)
                viz = next(iter(det.vizinhos.values()), None)
                partes = [f"⟳ {tot}", f"{numero(qps)} q/s", f"bcast {numero(s.get('bcast', 0))}/s",
                          f"repetidos {numero(det.repetidos)}"]
                if sond:
                    partes.append(f"sondas {sond.res.enviadas} env/{numero(ret)} voltas")
                if viz:
                    partes.append(f"{viz['viz'].rotulo} {viz['viz'].porta}")
                tela.status("  │  ".join(partes))
    except KeyboardInterrupt:
        pass
    finally:
        tela.fim_status()

    fim = time.monotonic()
    if sond:
        modo = f"sondas: {rodadas} rodada(s), " + ", ".join(f"VLAN {v}" if v else "sem tag" for v in vlans)
    # últimas leituras
    for q in cap.ler(100000):
        eth = det.processar(q.t, q.dados, q.tipo_pacote, q.vlan)
        if eth is not None and eth.tipo == Q.ETH_SONDA and sond and not q.saida:
            s = Q.sonda(eth)
            if s:
                sond.registrar(s, q.t, q.vlan if q.vlan is not None else eth.vlan)
    det.tick(fim, cap.estatisticas())
    cap.fechar()
    det.trocas_link_fim = rede.trocas_de_link(iface.nome)
    det.mc.grupos_do_host |= rede.grupos_do_host(iface.nome)
    det.mc.finalizar(fim)
    if loc:
        tela.status("finalizando consultas SNMP…")
        loc.encerrar()
        tela.fim_status()

    achados = det.achados(sond.res if sond else None, loc)
    med, pico = det.taxa_kernel()
    _mb, pb = det.taxa("bcast")
    dados = {
        "versao": __version__,
        "data": time.strftime("%Y-%m-%d %H:%M:%S"),
        "interface": iface.rotulo,
        "mac": iface.mac,
        "ip": iface.ip,
        "duracao_s": round(fim - inicio),
        "modo": modo,
        "mac_sonda": Q.mac_str(sond.mac_sonda) if sond else None,
        "conexao": det.conexao(),
        "achados": [x.dict() for x in achados],
        "multicast": det.mc.dict(),
        "multicast_secao": det.secao_multicast(),
        "snmp": loc.resultados() if loc else [],
        "snmp_falhas": loc.falhas() if loc else [],
        "resumo": {
            "quadros": det.total["total"], "media_qps": med, "pico_qps": pico, "pico_bcast": pb,
            "repetidos": det.repetidos, "eco_proprio": det.eco_proprio,
            "sondas": [sond.res.resumo_vlan(v) for v in sond.vlans] if sond else [],
        },
        "por_segundo": det.segundos,
    }
    txt = tela.relatorio(dados)
    print(txt)
    if a.relatorio:
        Path(a.relatorio).write_text(sem_cor(txt), encoding="utf-8")
        _dono(a.relatorio)
        print(f"relatório salvo em {a.relatorio}")
    if a.json:
        salvar_json(a.json, dados)
        _dono(a.json)
        print(f"JSON salvo em {a.json}")
    grave = any(GRAVIDADES[x.gravidade] <= 1 for x in achados)
    return 2 if grave else 0


def _dono(caminho: str) -> None:
    """Arquivos criados com sudo ficam com o usuário que chamou."""
    uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
    if uid and gid:
        try:
            os.chown(caminho, int(uid), int(gid))
        except OSError:
            pass


if __name__ == "__main__":
    sys.exit(main())
