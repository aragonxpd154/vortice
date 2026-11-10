# Histórico de versões

## 1.1.0 - 2026-11-10

Multicast e IGMP: o lado broadcast da rede.

- IGMP v1/v2/v3: querier de cada VLAN (IP, MAC, fabricante, versão e intervalo das consultas),
  mais de um querier, versões misturadas, querier com IP 0.0.0.0, pedidos SSM sem IGMPv3 e
  ausência de querier (em capturas acima de 125 s).
- Quem pediu cada grupo (reports e leaves IGMP).
- Fluxos multicast: taxa, tipo (MPEG-TS sobre UDP ou RTP/TS), erros de continuidade (CC) por PID,
  perdas de sequência RTP e interrupções.
- Multicast inundado: grupos que chegam à porta sem o notebook ter pedido (no Linux, comparando
  com `/proc/net/igmp`).
- Correlação: falhas no TS até 10 s depois de uma mudança de topologia STP, ou durante um loop,
  aparecem como "a rede afetou o multicast", com o switch e a porta que anunciaram o TC.
- Cópias SMPTE 2022-7 não são confundidas com loop.
- Seção MULTICAST E IGMP no relatório e no JSON.
- Localização por SNMP mais precisa: a porta de origem de um equipamento cujo MAC oscila não é
  mais apontada como porta do loop.
- Laboratório: cenários `multicast` e `tc-multicast`, TS com contador de continuidade correto,
  RTP, querier IGMP, reports e BPDUs com TC; o switch simulado conta broadcast por porta.

## 1.0.0 - 2026-11-08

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
