<p align="center">
  <img src="assets/banner.png" alt="Vórtice: localiza loops de camada 1 e 2 na rede e aponta o switch e a porta" width="100%">
</p>

<p align="center">
  <img src="https://img.shields.io/badge/vers%C3%A3o-1.1.0-4F46E5" alt="Versão 1.1.0">
  <img src="https://img.shields.io/badge/Zorin%20OS-pronto-15A6F0?logo=zorin&logoColor=white" alt="Zorin OS">
  <img src="https://img.shields.io/badge/Linux-Ubuntu%20%7C%20Debian-0F766E?logo=linux&logoColor=white" alt="Linux">
  <img src="https://img.shields.io/badge/Windows-.exe-0078D4?logo=windows&logoColor=white" alt="Windows">
  <img src="https://img.shields.io/badge/depend%C3%AAncias-nenhuma-2DD4BF" alt="Sem dependências">
  <a href="https://github.com/aragonxpd154/vortice/actions"><img src="https://github.com/aragonxpd154/vortice/actions/workflows/testes.yml/badge.svg" alt="Testes"></a>
  <img src="https://img.shields.io/badge/licen%C3%A7a-MIT-9FB7C2" alt="MIT">
</p>

Plugue o notebook em qualquer porta da rede e descubra se existe loop, de que tipo é e em que switch e porta ele está.

O **Vórtice** é o irmão do [Faro](https://github.com/aragonxpd154/faro). O Faro descobre *quem* está no cabo; o Vórtice descobre se o cabo, a porta ou a rede estão **em loop**. Ele nasceu na transmissão de TV, onde um loop numa rede de TS multicast (BTS/SFN) derruba o IGMP snooping, inunda o multicast e tira os transmissores do ar. Por isso, além do loop, ele olha o **multicast e o IGMP** da porta e mostra quando uma falha de rede chegou ao TS.

Ele não depende de nada além do Python que já vem no Linux. No Windows é um `.exe` único.

<p align="center">
  <a href="#instalação">Instalação</a> · <a href="#uso">Uso</a> · <a href="#como-funciona">Como funciona</a> · <a href="#problemas-comuns">Problemas comuns</a> · <a href="#desenvolvimento">Desenvolvimento</a> · <a href="CHANGELOG.md">Histórico</a>
</p>

## O que ele faz

### Loops

| Situação | Camada | Como o Vórtice reconhece |
|---|---|---|
| **Loopback no próprio cabo/porta do notebook** (fibra em "U", plugue de loop, conversor/SFP em teste) | 1 | O quadro que o notebook manda para *ele mesmo* volta; nenhum switch faz isso |
| **Loopback em outra porta** (rádio/STM-1/E1 em loop remoto, conversor de mídia em teste) | 1 | O broadcast de teste volta **exatamente uma vez** e o quadro "espelho" não volta |
| **Loop de camada 2 ativo / tempestade de broadcast** (cabo entre duas portas, switch não gerenciado em anel) | 2 | O broadcast de teste volta várias vezes; quadros idênticos circulam; o próprio tráfego do notebook volta |
| **Ponte entre VLANs** (cabo ligando uma porta da VLAN 100 a uma da 400, *native VLAN* trocada) | 2 | A sonda enviada numa VLAN volta marcada com outra; o mesmo quadro aparece nas duas |
| **Loop físico contido** (duas portas do mesmo switch chegando ao mesmo segmento) | 2 | LLDP/CDP ou BPDUs do mesmo equipamento chegando por portas diferentes |
| **STP instável** (porta oscilando, loop intermitente) | 2 | BPDUs com *Topology Change* em boa parte da captura, TCN, mais de uma raiz |
| **Link oscilando** | 1 | Mudanças de estado do link durante o teste |

### Falhas de multicast e IGMP (rede de TS)

| Situação | Como o Vórtice reconhece |
|---|---|
| **Loop ou mudança de topologia derrubando o TS** (o caso SFN) | Interrupções, erros de continuidade (CC) e perdas RTP no fluxo até 10 s depois de um TC do STP, ou durante um loop |
| **Fluxo com falhas sem causa na rede** | Os mesmos sinais, sem TC nem loop por perto: aponta para enlace, origem ou congestionamento |
| **Multicast inundado** (snooping desligado, sem querier, tabela esvaziada) | Grupos chegando à porta sem o notebook ter pedido |
| **Mais de um querier IGMP** na mesma VLAN | Consultas gerais vindas de IPs diferentes |
| **Versões de IGMP misturadas** | Queriers v2 e v3 na mesma VLAN |
| **Pedido com fonte (SSM) sem IGMPv3** | Reports v3 com fonte e querier só em v2 |
| **Querier com IP 0.0.0.0** | Consultas sem endereço de origem válido |
| **Sem querier** | Nenhuma consulta em mais de 125 s (o intervalo padrão), com tráfego multicast na VLAN |

O relatório ganha a seção **MULTICAST E IGMP**: quem é o querier de cada VLAN (IP, fabricante, versão e intervalo das consultas), quem pediu cada grupo e a tabela de fluxos recebidos (grupo, origem, tipo TS/RTP, Mb/s, erros de CC, interrupções e perdas RTP).

<details>
<summary>Exemplo: mudança de topologia STP derrubando um fluxo RTP/TS</summary>
<p align="center"><img src="assets/print-multicast.png" alt="Mudança de topologia afetando o multicast" width="100%"></p>
</details>

### Onde está o loop

O Vórtice responde em três níveis, do mais simples ao mais preciso:

1. **Onde você está:** pelo LLDP/CDP/STP: nome do switch, porta, IP de gerência e VLAN nativa.
2. **Pelo próprio tráfego:** quais portas de qual switch aparecem juntas no segmento e quais equipamentos estão com tráfego circulando.
3. **Pelos switches (SNMP):** com `--snmp`, o Vórtice consulta a tabela de MAC enquanto as sondas estão no ar. As sondas saem com um **MAC exclusivo** (`02:56:54:…`). Sem loop, os switches aprendem esse MAC na porta do notebook. Com loop, ele reaparece na **porta por onde o loop volta**. Também segue os MACs que estão oscilando entre portas e a porta com broadcast anormal.

<p align="center"><img src="assets/print-loop-l2.png" alt="Loop de camada 2 localizado nas portas Gi1/0/5 e Gi1/0/6" width="100%"></p>

<details>
<summary>Exemplo: rádio em loop remoto numa porta do switch</summary>
<p align="center"><img src="assets/print-loop-l1.png" alt="Loopback em outra porta" width="100%"></p>
</details>

## Instalação

### Zorin OS / Ubuntu / Debian

Baixe o `vortice_<versão>_all.deb` na página de [Releases](https://github.com/aragonxpd154/vortice/releases) e dê dois cliques nele (ou `sudo apt install ./vortice_1.1.0_all.deb`).

Depois de instalado, o **Vórtice aparece com o logo no menu de aplicativos** e ganha um **atalho na Área de Trabalho**. Clicando com o botão direito no ícone há também os modos *só escutar* e *vigiar até fechar*. O atalho pede a sua senha, roda o teste com `--snmp auto` e salva o relatório em `~/Vortice/`.

> Se o Zorin mostrar o atalho da Área de Trabalho com um aviso, clique com o botão direito nele e escolha **Permitir execução** (só na primeira vez).

A partir do código: `sudo ./instalar.sh` (gera o `.deb` e instala). Para remover: `sudo ./desinstalar.sh`.

### Windows

1. Instale o **[Npcap](https://npcap.com)** (o mesmo do Wireshark; se o Wireshark já está no PC, o Npcap já está).
2. Baixe o `vortice_<versão>_windows_x64.exe` em [Releases](https://github.com/aragonxpd154/vortice/releases).
3. Dê dois cliques. Ele roda o teste, mostra o relatório e salva uma cópia em `Documentos\Vortice\`. Pelo Prompt de Comando aceita as mesmas opções do Linux (`vortice.exe --help`).

Se o Npcap foi instalado com *"Restrict Npcap driver's access to Administrators only"*, execute como administrador.

## Uso

```bash
sudo vortice                          # escolhe a interface de cabo, 20 s, sondas na VLAN da porta
sudo vortice --snmp auto              # e consulta os switches que se anunciarem por LLDP/CDP
sudo vortice --snmp 10.0.0.2,10.0.0.3 --comunidade public
sudo vortice --vlan 1,400             # porta tronco: testa as VLANs 1 e 400 com tag
sudo vortice --passivo                # não transmite nada, só escuta
sudo vortice -t 0 --log               # vigia até Ctrl+C mostrando os eventos
sudo vortice -t 130                   # captura longa: confirma se existe querier IGMP
sudo vortice --json loop.json --relatorio loop.txt
vortice --listar-interfaces
```

| Opção | Para quê |
|---|---|
| `-i NOME` | interface (padrão: a de cabo com link; no Windows aceita o nome "Ethernet 2") |
| `-t SEG` | duração (padrão 20 s; `0` = até Ctrl+C) |
| `--snmp IPs\|auto` | localizar a porta do loop nos switches (SNMP v2c, só leitura) |
| `--comunidade TEXTO` | comunidade SNMP (padrão `public`) |
| `--vlan LISTA` | VLANs para sondar com tag 802.1Q (ex.: `1,400` ou `100-110`) |
| `--passivo` | não envia sondas |
| `--sondas N` | rodadas de sondas (padrão 5) |
| `--limiar-broadcast N` | broadcasts/s considerados altos (padrão 300) |
| `--json ARQ` / `--relatorio ARQ` | salvar o resultado |
| `--log` | mostrar eventos ao vivo |

**Códigos de saída:** `0` sem loop · `2` loop ou problema grave encontrado · `1` erro. Servem para rodar o Vórtice em script ou integrá-lo a um painel de monitoramento.

### É seguro rodar em rede de produção?

O que o Vórtice transmite, por rodada e por VLAN: **dois quadros de 60 bytes** com ethertype `0x88B5` (reservado pelo IEEE para testes locais). Por padrão são 5 rodadas, uma por segundo (com `--snmp`, uma a cada 2 s até o fim). Nenhum equipamento de produção processa esse ethertype.

Se houver loop, essas sondas circulam junto com o resto do tráfego até o loop ser desfeito. A carga extra é desprezível perto da tempestade que já existe. Mesmo assim, para não transmitir absolutamente nada, use `--passivo`: o diagnóstico de camada 2 continua funcionando, só não há a separação fina entre os tipos de loopback.

O SNMP é só leitura (GET/GETNEXT/GETBULK) e consulta apenas tabelas de MAC, nomes de portas e contadores.

A análise de multicast e IGMP é só escuta: o Vórtice não entra em grupos nem manda consultas IGMP.

## Como funciona

```
                ┌───────────── sondas (2 quadros/rodada) ─────────────┐
 notebook ──────┤  broadcast  src=02:56:54:xx:xx:xx (MAC exclusivo)   ├────► switch ──► ...
                │  espelho    src=dst=MAC do notebook                 │
                └─────────────────────────────────────────────────────┘

   espelho voltou?   cópias do broadcast   conclusão
   ───────────────   ───────────────────   ────────────────────────────────────────────
   sim               1                     loopback no próprio cabo/porta (camada 1)
   não               1                     loopback em OUTRA porta do switch (camada 1)
   -                 várias / sem parar     loop de camada 2 ativo (tempestade)
   -                 em outra VLAN          ponte entre VLANs
   não               0                     sem loop ativo nessa VLAN
```

Em paralelo, a escuta passiva procura quadros idênticos repetindo em menos de 1 s, o mesmo quadro em duas VLANs, eco do próprio MAC, BPDUs (STP/RSTP/MSTP/PVST+), LLDP/CDP e a taxa de broadcast.

### Multicast e IGMP

- **Querier:** cada consulta geral IGMP (v1, v2 ou v3) registra IP, MAC, versão e horário. Com duas ou mais consultas, o Vórtice calcula o intervalo. Pela eleição do IGMP, o querier que deveria ficar é o de menor IP.
- **Fluxos:** cada grupo/origem/porta UDP vira um fluxo. O Vórtice reconhece MPEG-TS sobre UDP e RTP/TS (payload 33, como SMPTE 2022) e confere o contador de continuidade de cada PID do TS (respeitando pacotes repetidos, campos só de adaptação e o indicador de descontinuidade) e a sequência RTP.
- **Interrupção:** um fluxo que fica parado por mais de 8 vezes o intervalo normal entre pacotes (mínimo de 150 ms).
- **Inundação:** no Linux, o Vórtice lê em `/proc/net/igmp` os grupos que o próprio notebook pediu. Qualquer outro grupo que chegue está sendo inundado pelo switch.
- **Correlação:** cada falha é comparada com os segundos em que houve TC do STP ou quadros circulando. Se a falha acontece até 10 s depois, ou se há loop ativo na captura, o relatório diz que a rede derrubou o TS e aponta o switch e a porta que anunciaram o TC.
- **SMPTE 2022-7:** as duas cópias de um mesmo pacote (caminhos redundantes) ficam abaixo do limiar de repetição e não são confundidas com loop.

### Limitações

- Um loop só é visível **na VLAN em que acontece**. Em porta de acesso, o Vórtice enxerga a VLAN daquela porta; em tronco, use `--vlan`.
- Um loop **contido pelo STP** não gera tráfego. O Vórtice só o enxerga quando as duas portas chegam ao segmento onde o notebook está.
- Com o enlace do loop saturado, as sondas podem ser descartadas. Nesse caso o diagnóstico vem da escuta passiva e do SNMP.
- No Windows, muitas placas removem as tags de VLAN antes de entregar o quadro; para sondar VLANs com tag, prefira o Linux.
- A versão Windows foi testada sob Wine, com a implementação de `wpcap.dll` do próprio Wine. Falta validar num notebook Windows com o Npcap de verdade.
- Para afirmar que **não há querier**, a captura precisa passar de 125 s (`-t 130`); em capturas curtas o relatório só avisa que nenhuma consulta foi vista.
- A análise do TS cobre continuidade (CC), sequência RTP e interrupções; não analisa PCR, tabelas PSI/SI nem MIP do SFN. O IPv6 (MLD) ainda não é analisado.
- No Windows não há leitura dos grupos pedidos pelo notebook; todo fluxo recebido aparece como não pedido.
- São analisados até 64 fluxos por captura.

## Problemas comuns

| Sintoma | Solução |
|---|---|
| Diz que não há loop, mas a rede está com problema | o loop só aparece na VLAN em que acontece; em porta tronco, use `--vlan` |
| Acha o loop, mas não a porta | use `--snmp auto` ou informe os IPs dos switches e a comunidade |
| Não confirma se existe querier | a captura precisa passar de 125 s: `sudo vortice -t 130` |
| No Windows, não captura nada | instale o [Npcap](https://npcap.com); se ele foi restrito a administradores, execute como administrador |
| No Windows, as VLANs com tag não aparecem | muitas placas removem a tag antes de entregar o quadro; prefira o Linux |

## Desenvolvimento

### Laboratório

Dá para ver tudo funcionando sem tocar na rede real. O laboratório usa *network namespaces* do Linux, um switch virtual com agente SNMP que lê a tabela de MAC real da bridge, e equipamentos simulados conversando:

```bash
sudo tests/lab/montar.sh l2                     # cenários: limpo, l1-local, l1-remoto, l2, naogerenciado, vlan, multicast, tc-multicast
sudo ./vortice.sh -i vortice0 --snmp auto
sudo tests/lab/montar.sh desmontar
```

| Cenário | O que simula | Resultado esperado |
|---|---|---|
| `limpo` | switch com encoder e transmissor | nenhum loop |
| `l1-local` | fibra em "U" no cabo do notebook | loopback no próprio enlace |
| `l1-remoto` | rádio em loop remoto na Gi1/0/5 | loopback em outra porta → Gi1/0/5 |
| `l2` | cabo entre Gi1/0/5 e Gi1/0/6 | loop de camada 2 → Gi1/0/5 e Gi1/0/6 |
| `naogerenciado` | switch gerenciado com dois uplinks num switch não gerenciado | duas portas do mesmo switch no segmento |
| `vlan` | tronco 100/400 e cabo unindo as duas VLANs | ponte entre VLAN 100 e 400 |
| `multicast` | encoder com TS, dois queriers (IGMPv2 e v3), switch sem IGMP snooping | mais de um querier, versões misturadas, multicast inundado |
| `tc-multicast` | mudança de topologia a cada 12 s e o TS (RTP) falhando logo depois | a mudança de topologia afetou o multicast, com o switch e a porta do TC |

Os loops do laboratório são limitados a ~1 Mbit/s por porta para não travar o PC.

### Testes

```bash
python3 -m unittest discover -s tests -t .      # não precisa de root
```

### Gerar os pacotes

```bash
packaging/build-deb.sh                           # → dist/vortice_<versão>_all.deb
py packaging\windows\build-exe.py                # no Windows, com: py -m pip install pyinstaller
```

A cada *tag* `v*` enviada ao GitHub, o GitHub Actions roda os testes, gera o `.deb` e o `.exe` e publica os dois numa Release.

### Estrutura

```text
vortice/
├── vortice/
│   ├── cli.py            linha de comando e orquestração
│   ├── rede.py           escolhe a implementação de rede do sistema
│   ├── rede_linux.py     captura/injeção crua (AF_PACKET) com VLAN e estatísticas do kernel
│   ├── rede_windows.py   captura/injeção pelo Npcap (wpcap.dll)
│   ├── quadros.py        Ethernet/802.1Q, STP/RSTP/MSTP/PVST+, LLDP, CDP, ARP e a sonda
│   ├── sonda.py          sondas de loop e classificação camada 1 × camada 2
│   ├── detector.py       análise passiva e diagnóstico
│   ├── snmp.py           cliente SNMP v2c (BER) em Python puro
│   ├── localizar.py      porta do loop pelos switches (BRIDGE/Q-BRIDGE/IF-MIB)
│   ├── multicast.py      IGMP (querier, grupos), fluxos TS/RTP, continuidade e interrupções
│   ├── tela.py           status ao vivo, relatório e JSON
│   ├── oui.py            fabricante pelo MAC
│   └── dados/oui.tsv.gz  base IEEE embutida
├── tests/                testes unitários e laboratório de rede virtual (tests/lab)
├── packaging/            .deb, atalho, ícones, metadados da loja, build do .exe
└── assets/               logo, banner, prints
```

## Licença

Código sob a licença [MIT](LICENSE). A base de fabricantes vem do registro público do IEEE ([NOTICE](NOTICE)).

<p align="center">
  <img src="assets/obellab.png" alt="ObelLab: radiodifusão, redes e eletrônica" width="340"><br>
  <sub>© 2026 <a href="https://github.com/aragonxpd154">Marcos Santos</a> · ObelLab</sub>
</p>
