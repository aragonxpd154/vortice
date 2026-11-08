<p align="center"><img src="assets/banner.png" alt="Vórtice" width="820"></p>

<p align="center">
  <b>Plugue o notebook em qualquer porta da rede e descubra se existe loop, de que tipo é e em que switch e porta ele está.</b>
</p>

<p align="center">
  <a href="https://github.com/aragonxpd154/vortice/actions"><img src="https://github.com/aragonxpd154/vortice/actions/workflows/testes.yml/badge.svg" alt="testes"></a>
  <img src="https://img.shields.io/badge/Zorin%20OS%20%2F%20Ubuntu-.deb-15A6F0" alt=".deb">
  <img src="https://img.shields.io/badge/Windows-.exe-0078D4" alt=".exe">
  <img src="https://img.shields.io/badge/licen%C3%A7a-MIT-green" alt="MIT">
</p>

---

O **Vórtice** é o irmão do [Faro](https://github.com/aragonxpd154/faro). O Faro descobre *quem* está no cabo; o Vórtice descobre se o cabo, a porta ou a rede estão **em loop**. Ele nasceu na transmissão de TV, onde um loop numa rede de TS multicast (BTS/SFN) derruba o IGMP snooping, inunda o multicast e tira os transmissores do ar.

Ele não depende de nada além do Python que já vem no Linux. No Windows é um `.exe` único.

## O que ele encontra

| Situação | Camada | Como o Vórtice reconhece |
|---|---|---|
| **Loopback no próprio cabo/porta do notebook** (fibra em "U", plugue de loop, conversor/SFP em teste) | 1 | O quadro que o notebook manda para *ele mesmo* volta; nenhum switch faz isso |
| **Loopback em outra porta** (rádio/STM-1/E1 em loop remoto, conversor de mídia em teste) | 1 | O broadcast de teste volta **exatamente uma vez** e o quadro "espelho" não volta |
| **Loop de camada 2 ativo / tempestade de broadcast** (cabo entre duas portas, switch não gerenciado em anel) | 2 | O broadcast de teste volta várias vezes; quadros idênticos circulam; o próprio tráfego do notebook volta |
| **Ponte entre VLANs** (cabo ligando uma porta da VLAN 100 a uma da 400, *native VLAN* trocada) | 2 | A sonda enviada numa VLAN volta marcada com outra; o mesmo quadro aparece nas duas |
| **Loop físico contido** (duas portas do mesmo switch chegando ao mesmo segmento) | 2 | LLDP/CDP ou BPDUs do mesmo equipamento chegando por portas diferentes |
| **STP instável** (porta oscilando, loop intermitente) | 2 | BPDUs com *Topology Change* em boa parte da captura, TCN, mais de uma raiz |
| **Link oscilando** | 1 | Mudanças de estado do link durante o teste |

## Onde está o loop

O Vórtice responde em três níveis, do mais simples ao mais preciso:

1. **Onde você está** — pelo LLDP/CDP/STP: nome do switch, porta, IP de gerência e VLAN nativa.
2. **Pelo próprio tráfego** — quais portas de qual switch aparecem juntas no segmento e quais equipamentos estão com tráfego circulando.
3. **Pelos switches (SNMP)** — com `--snmp`, o Vórtice consulta a tabela de MAC enquanto as sondas estão no ar. As sondas saem com um **MAC exclusivo** (`02:56:54:…`). Sem loop, os switches aprendem esse MAC na porta do notebook. Com loop, ele reaparece na **porta por onde o loop volta**. Também segue os MACs que estão oscilando entre portas e a porta com broadcast anormal.

<p align="center"><img src="assets/print-loop-l2.png" alt="Loop de camada 2 localizado nas portas Gi1/0/5 e Gi1/0/6" width="860"></p>

<details>
<summary>Exemplo: rádio em loop remoto numa porta do switch</summary>
<p align="center"><img src="assets/print-loop-l1.png" alt="Loopback em outra porta" width="860"></p>
</details>

## Instalar

### Zorin OS / Ubuntu / Debian

Baixe o `vortice_<versão>_all.deb` na página de [Releases](https://github.com/aragonxpd154/vortice/releases) e dê dois cliques nele (ou `sudo apt install ./vortice_1.0.0_all.deb`).

Depois de instalado, o **Vórtice aparece com o logo no menu de aplicativos** e ganha um **atalho na Área de Trabalho**. Clicando com o botão direito no ícone há também os modos *só escutar* e *vigiar até fechar*. O atalho pede a sua senha, roda o teste com `--snmp auto` e salva o relatório em `~/Vortice/`.

> Se o Zorin mostrar o atalho da Área de Trabalho com um aviso, clique com o botão direito nele e escolha **Permitir execução** (só na primeira vez).

A partir do código: `sudo ./instalar.sh` (gera o `.deb` e instala). Para remover: `sudo ./desinstalar.sh`.

### Windows

1. Instale o **[Npcap](https://npcap.com)** (o mesmo do Wireshark; se o Wireshark já está no PC, o Npcap já está).
2. Baixe o `vortice_<versão>_windows_x64.exe` em [Releases](https://github.com/aragonxpd154/vortice/releases).
3. Dê dois cliques. Ele roda o teste, mostra o relatório e salva uma cópia em `Documentos\Vortice\`. Pelo Prompt de Comando aceita as mesmas opções do Linux (`vortice.exe --help`).

Se o Npcap foi instalado com *"Restrict Npcap driver's access to Administrators only"*, execute como administrador.

## Usar

```bash
sudo vortice                          # escolhe a interface de cabo, 20 s, sondas na VLAN da porta
sudo vortice --snmp auto              # e consulta os switches que se anunciarem por LLDP/CDP
sudo vortice --snmp 10.0.0.2,10.0.0.3 --comunidade public
sudo vortice --vlan 1,400             # porta tronco: testa as VLANs 1 e 400 com tag
sudo vortice --passivo                # não transmite nada, só escuta
sudo vortice -t 0 --log               # vigia até Ctrl+C mostrando os eventos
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
   —                 várias / sem parar     loop de camada 2 ativo (tempestade)
   —                 em outra VLAN          ponte entre VLANs
   não               0                     sem loop ativo nessa VLAN
```

Em paralelo, a escuta passiva procura quadros idênticos repetindo em menos de 1 s, o mesmo quadro em duas VLANs, eco do próprio MAC, BPDUs (STP/RSTP/MSTP/PVST+), LLDP/CDP e a taxa de broadcast.

### Limitações honestas

- Um loop só é visível **na VLAN em que acontece**. Em porta de acesso, o Vórtice enxerga a VLAN daquela porta; em tronco, use `--vlan`.
- Um loop **contido pelo STP** não gera tráfego. O Vórtice só o enxerga quando as duas portas chegam ao segmento onde o notebook está.
- Com o enlace do loop saturado, as sondas podem ser descartadas. Nesse caso o diagnóstico vem da escuta passiva e do SNMP.
- No Windows, muitas placas removem as tags de VLAN antes de entregar o quadro; para sondar VLANs com tag, prefira o Linux.
- A versão Windows foi testada sob Wine, com a implementação de `wpcap.dll` do próprio Wine. Falta validar num notebook Windows com o Npcap de verdade.

## Laboratório

Dá para ver tudo funcionando sem tocar na rede real. O laboratório usa *network namespaces* do Linux, um switch virtual com agente SNMP que lê a tabela de MAC real da bridge, e equipamentos simulados conversando:

```bash
sudo tests/lab/montar.sh l2                     # cenários: limpo, l1-local, l1-remoto, l2, naogerenciado, vlan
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

Os loops do laboratório são limitados a ~1 Mbit/s por porta para não travar o PC.

## Testes

```bash
python3 -m unittest discover -s tests -t .      # não precisa de root
```

## Gerar os pacotes

```bash
packaging/build-deb.sh                           # → dist/vortice_<versão>_all.deb
py packaging\windows\build-exe.py                # no Windows, com: py -m pip install pyinstaller
```

A cada *tag* `v*` enviada ao GitHub, o GitHub Actions roda os testes, gera o `.deb` e o `.exe` e publica os dois numa Release.

## Estrutura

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
│   ├── tela.py           status ao vivo, relatório e JSON
│   ├── oui.py            fabricante pelo MAC
│   └── dados/oui.tsv.gz  base IEEE embutida
├── tests/                testes unitários e laboratório de rede virtual (tests/lab)
├── packaging/            .deb, atalho, ícones, metadados da loja, build do .exe
└── assets/               logo, banner, prints
```

## Licença

[MIT](LICENSE) © Marcos Santos. A base de fabricantes vem do registro público do IEEE ([NOTICE](NOTICE)).
