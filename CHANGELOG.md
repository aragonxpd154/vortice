# Histórico de versões

## 1.0.0 — 2026-11-08

Primeira versão.

- Sondas de loop (broadcast com MAC exclusivo + quadro "espelho") que separam:
  loopback no próprio cabo, loopback em outra porta (rádio/conversor/E1/STM-1) e
  loop de camada 2 com tempestade.
- Sondas com tag 802.1Q (`--vlan`) e detecção de ponte entre VLANs.
- Análise passiva: quadros idênticos circulando, eco do próprio MAC, taxa de broadcast,
  oscilação do link e descarte da captura.
- STP/RSTP/MSTP/PVST+: duas portas do mesmo switch no segmento, mudanças de topologia (TC),
  mais de uma raiz.
- LLDP/CDP: switch e porta onde o notebook está; mesmo equipamento por duas portas.
- Localização por SNMP v2c (BRIDGE-MIB, Q-BRIDGE-MIB, IF-MIB): porta onde o MAC da sonda
  reaparece, MACs oscilando entre portas, porta com broadcast anormal, mudanças de topologia.
  `--snmp auto` consulta os switches anunciados por LLDP/CDP.
- Relatório em texto e JSON; códigos de saída para automação (0 sem loop, 2 com loop).
- Laboratório com network namespaces (6 cenários) e switch simulado com SNMP/LLDP.
- Pacote .deb para Zorin OS/Ubuntu com logo e atalho no menu e na Área de Trabalho.
- `vortice.exe` para Windows (Npcap), arquivo único, sem precisar instalar Python.
