"""Linha de status ao vivo, relatório final e exportação."""

from __future__ import annotations

import json
import os
import re
import sys
import time
from typing import Optional

from . import __version__

_ANSI = re.compile(r"\x1b\[[0-9;]*m")
COR_GRAV = {"crítico": "1;31", "alto": "1;33", "médio": "33", "info": "36"}


class Tela:
    def __init__(self, cor: Optional[bool] = None, log: bool = False):
        self.tty = sys.stderr.isatty()
        if cor is None:
            cor = bool(os.environ.get("FORCE_COLOR")) or (sys.stdout.isatty() and os.environ.get("NO_COLOR") is None)
        self.cor = cor
        self.log = log
        self._status_ativo = False

    def c(self, codigo: str, txt: str) -> str:
        return f"\x1b[{codigo}m{txt}\x1b[0m" if self.cor else txt

    def aviso(self, msg: str) -> None:
        self._limpar()
        print(self.c("33", "! ") + msg, file=sys.stderr, flush=True)

    def evento(self, msg: str) -> None:
        if self.log:
            self._limpar()
            print(f"{time.strftime('%H:%M:%S')}  {msg}", file=sys.stderr, flush=True)

    def status(self, msg: str) -> None:
        if self.tty:
            largura = max(40, _colunas() - 1)
            print("\r\x1b[2K" + msg[:largura], end="", file=sys.stderr, flush=True)
            self._status_ativo = True

    def _limpar(self) -> None:
        if self._status_ativo:
            print("\r\x1b[2K", end="", file=sys.stderr, flush=True)
            self._status_ativo = False

    def fim_status(self) -> None:
        self._limpar()

    # ---------------------------------------------------------------- relatório

    def relatorio(self, dados: dict) -> str:
        c = self.c
        L = []
        L.append(c("1;36", f"╭─ Vórtice {__version__} ─ localizador de loops de camada 1 e 2"))
        L.append(c("36", "│ ") + f"Interface {dados['interface']} ({dados['mac']})  ·  {dados['duracao_s']} s  ·  "
                 + dados["modo"])
        L.append(c("36", "╰" + "─" * 60))
        L.append("")
        L.append(c("1", "ONDE VOCÊ ESTÁ CONECTADO"))
        if dados["conexao"]:
            L += [f"  {x}" for x in dados["conexao"]]
        else:
            L.append("  Nenhum switch se anunciou (LLDP/CDP/STP) nesta porta durante a captura.")
        L.append("")
        L.append(c("1", "DIAGNÓSTICO"))
        for a in dados["achados"]:
            g = a["gravidade"]
            cam = "[multicast] " if a["camada"] == "mcast" else (
                f"[camada {a['camada']}] " if a["camada"] not in ("-", "") else "")
            L.append("")
            L.append(f"  {c(COR_GRAV[g], '● ' + g.upper())}  {cam}{c('1', a['titulo'])}")
            if a["onde"]:
                L.append(c("1", "    Onde:"))
                L += [f"      → {x}" if not x.endswith(":") else f"      {x}" for x in a["onde"]]
            if a["evidencias"]:
                L.append(c("1", "    Evidências:"))
                L += [f"      · {x}" if not x.startswith("  ") else f"        {x.strip()}" for x in a["evidencias"]]
            if a["acao"]:
                L.append(c("1", "    O que fazer:"))
                L += [f"      {i}. {x}" for i, x in enumerate(a["acao"], 1)]
        if dados.get("multicast_secao"):
            L.append("")
            L.append(c("1", "MULTICAST E IGMP"))
            L += [f"  {x}" for x in dados["multicast_secao"]]
        if dados.get("snmp"):
            L.append("")
            L.append(c("1", "SWITCHES CONSULTADOS (SNMP)"))
            for s in dados["snmp"]:
                if s["erro"]:
                    L.append(f"  {s['ip']}: {c('33', s['erro'])}")
                    continue
                L.append(f"  {s['nome']} ({s['ip']}) {s['descricao']}")
                L.append(f"    porta do notebook: {s['porta_notebook'] or '?'}  ·  {s['amostras']} amostras")
                vist = ", ".join(f"{p} [{n}x]" for p, n in s["mac_sonda_visto_em"].items()) or "não apareceu"
                L.append(f"    MAC da sonda aprendido em: {vist}")
                if s["broadcast_por_porta"]:
                    L.append("    broadcast recebido por porta: " +
                             ", ".join(f"{p} {r:.0f}/s" for p, r in s["broadcast_por_porta"]))
                if s["stp_mudancas_durante"] is not None:
                    L.append(f"    STP: {s['stp_mudancas_durante']} mudança(s) de topologia durante o teste"
                             + (f"; última há {s['stp_ultima_mudanca_s']} s" if s["stp_ultima_mudanca_s"] is not None else ""))
        r = dados["resumo"]
        L.append("")
        L.append(c("1", "RESUMO"))
        L.append(f"  Quadros recebidos: {r['quadros']}  ·  média {r['media_qps']:.0f}/s  ·  pico {r['pico_qps']:.0f}/s"
                 f"  ·  broadcast pico {r['pico_bcast']:.0f}/s")
        L.append(f"  Quadros repetidos (circulando): {r['repetidos']}  ·  eco do próprio MAC: {r['eco_proprio']}")
        if r.get("sondas"):
            for s in r["sondas"]:
                vl = f"VLAN {s['vlan']}" if s["vlan"] else "sem tag"
                L.append(f"  Sondas ({vl}): {s['sondas']} enviadas, {s['voltaram']} voltaram, "
                         f"{s['copias_total']} cópias (máx {s['copias_max']}/sonda)"
                         + (f", 1ª em {s['latencia_ms']} ms" if s["latencia_ms"] is not None else "")
                         + (f"; espelho voltou {s['espelho_voltou']}x" if s["espelho_voltou"] else ""))
        L.append("")
        return "\n".join(L)


def sem_cor(txt: str) -> str:
    return _ANSI.sub("", txt)


def salvar_json(caminho: str, dados: dict) -> None:
    with open(caminho, "w", encoding="utf-8") as f:
        json.dump(dados, f, ensure_ascii=False, indent=2, default=_json_padrao)


def _json_padrao(o):
    if isinstance(o, (set, frozenset)):
        return sorted(o)
    if isinstance(o, bytes):
        return o.hex(":")
    return str(o)


def _colunas() -> int:
    try:
        return os.get_terminal_size(sys.stderr.fileno()).columns
    except OSError:
        return 100


def numero(n: float) -> str:
    if n >= 1_000_000:
        return f"{n / 1_000_000:.1f}M"
    if n >= 10_000:
        return f"{n / 1000:.0f}k"
    if n >= 1000:
        return f"{n / 1000:.1f}k"
    return f"{n:.0f}"
